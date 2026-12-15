#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""引擎 x 现成工具 覆盖率对照表（2026-11-19）。

为什么要这张表：本项目的引擎里有相当一部分是「手写判据」，而 thirdparty/ 与
tool_directory.yaml 里早就声明了成熟工具（nuclei/trivy/sqlmap/dalfox/trufflehog/...）。
手写判据的误报率与维护成本都高于直接调权威工具，但**先要看见缺口**才谈得上替换。

口径（三档，写死在 LEVELS 里，不靠感觉）：
  full    —— 有权威工具能直接给出结论（我们只做归一化/去重/定级）
  partial —— 工具覆盖一部分判据，剩余仍需自研（写明缺哪块）
  none    —— 业界没有成熟开源实现，只能自研（业务逻辑/编排等）
  ungated —— 需要目标凭据或特定环境（云配置审计等），不能对任意 URL 跑

生成的表格是**脚本产物**，不要手改；改口径请改本文件的 MAP。
"""
import sys as _sys

# Layout guard (tests/test_layout_guard.py) forbids __pycache__ in scripts/.
_sys.dont_write_bytecode = True

import argparse  # noqa: E402
import ast  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from pathlib import Path  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ENGINES_DIR = ROOT / 'src' / 'vulnclaw' / 'engines'
TOOL_DIR = ROOT / 'src' / 'vulnclaw' / 'core' / 'data' / 'tool_directory.yaml'
DEFAULT_OUT = ROOT / 'docs' / 'reports' / 'ENGINE_TOOL_COVERAGE.md'

LEVELS = ('full', 'partial', 'none', 'ungated')
LEVEL_LABEL = {
    'full': '完全可替代（工具给结论）',
    'partial': '部分覆盖（工具 + 自研补充）',
    'none': '无现成实现（只能自研）',
    'ungated': '需凭据/特定环境',
}

#: engine -> (level, tool, 说明)。说明必须写「工具凭什么覆盖」或「缺哪块」。
MAP = {
    'sqli': ('full', 'sqlmap', '深度注入由 sqlmap 主判；我们只做归一化与风险定级'),
    # 2026-11-22 批次11 核对：top-xss-params（http/vulnerabilities/generic/，high）逐参数注入 svg/onload
    # 载荷（38 个参数）并要求载荷字符串回显在响应体 ⇒ 与引擎反射线同一事实 ⇒ 模式C；http/ 全部二级目录
    # （剔 cves）由 CVE 线加载 ⇒ high 可放行。xss-fuzz（同目录，medium）由 medium 定向线放行 ⇒ 模式C。
    # ⚠ 覆盖窄于引擎：模板只打固定参数表 + 反射回显，无存储型/表单跟踪 ⇒ 存储支仍自研。
    'xss': ('partial', 'dalfox / nuclei', 'top-xss-params（http/vulnerabilities/generic/，high；38 参 × svg/onload 载荷回显，CVE 线放行）+ xss-fuzz（同目录，medium，medium 定向线放行）——已接线（模式C，2026-11-23）：反射行/JS执行行按同源+端点级路径相等背书；疑似行由 xss-uri-reflected（low，TLS/低档线放行）背书；存储/表单跟踪支仍自研（dalfox 只作第二意见）'),
    # 2026-11-21 实文核对：库里**没有**通用命令注入模板——只有产品固定端点
    # （netmizer-cmd-rce / nginxwebui-runcmd-rce）与 CVE-2021-41773/42013（固定利用路径）。
    # 引擎判"任意参数注入分隔符⇒回显/延时/OOB"，模板判"特定产品/CVE 端点" = NOT。
    # 2026-11-22 批次11 核对：header-command-injection（http/fuzzing/，critical；请求头注入 ⇒ 响应体含
    # uid= / gid= / groups= 或 root:.*:0:0）⇒ 与引擎「注入 ⇒ 回显」同一事实 ⇒ 模式C；critical 由 CVE 线放行。
    # ⚠ unix-command-injection 在 dast/vulnerabilities/injection/（需 -dast ⇒ 生产链恒不执行）⇒ 不背书。
    # ⚠ 覆盖窄于引擎：模板只打请求头这一通道，引擎判「任意参数注入分隔符 ⇒ 回显/延时/OOB」⇒ 参数支仍自研。
    'cmdi': ('partial', 'nuclei', 'header-command-injection（http/fuzzing/，critical；请求头注入 ⇒ body 含 uid=/gid=/groups=）——已接线（模式C，2026-11-23，cross-vector-same-sink 汇点互证），CVE 线 critical,high 放行；⚠ unix-command-injection 在 dast/ 需 -dast ⇒ 恒不执行 ⇒ 不背书；只判头注入一支，参数/延时/OOB 通道仍自研'),
    # 2026-11-22 批次9 实文核对（dast 前提被推翻后重核）：可用模板只有 generic/ 3 条（high），
    # matcher 与引擎 FILE_INCLUDE_INDICATORS 强证据线同型（root:x:0:0/win.ini/web.xml）。
    # ⚠ dast/ 的 lfi-keyed/linux-lfi-fuzz/windows-lfi-fuzz 需 -dast，生产链从不传 ⇒ 恒不执行，不可背书。
    # 只背书规范文件内容回显 finding；.env 泄露/Base64/目录列表/php://filter 通道仍自研。
    'lfi': ('partial', 'nuclei', 'nuclei generic-linux-lfi + generic-windows-lfi + generic-j2ee-lfi（http/vulnerabilities/generic/，high）——已接线（模式C，2026-11-22）：只给 file_read=True 的明文文件内容回显行补工具出处，不改档位、不闭嘴；⚠ dast/ 三条需 -dast ⇒ 恒不执行；.env/Base64/目录列表通道仍自研'),
    # 2026-11-22 批次9 核对：唯一通用模板 generic-rfi 在 dast/vulnerabilities/rfi/（需 -dast ⇒ 恒不执行）
    # 且 payload 指向外部 rfi.nessus.org（本机不可达 ⇒ 恒不命中）；http/ 下其余 rfi 命中均为产品固定端点。
    'rfi': ('partial', '（无通用RFI模板，NOT）', '库内唯一通用模板 generic-rfi 需 -dast 且依赖外部 rfi.nessus.org ⇒ 恒不命中；其余命中均为产品固定端点 ⇒ 引擎 getaddrinfo 弱证据线纯自研'),
    # 2026-11-22 批次9 核对：twig-php-ssti（http/vulnerabilities/other/，high）的算术带内回显
    # （{{1337*1338}}→1788906 + status≠404）与引擎 L1 同一事实 ⇒ 只能模式C追加；
    # 但模板只覆盖 Twig + 固定参数 search_key 一支，引擎覆盖 16 种模板引擎 × 任意参数 ⇒ 其余仍自研。
    # ⚠ dast/vulnerabilities/ssti/* 实为 24 个文件（顶层 5 + oob/ 19）需 -dast ⇒ 恒不执行，不可背书。
    'ssti': ('partial', 'nuclei', 'nuclei twig-php-ssti（http/vulnerabilities/other/，high）算术带内回显与引擎 L1 同一事实⇒已接线（模式C，2026-11-22）：只给 calc_verified 的 L1 行补工具出处，L2/L3 不背书；仅 Twig+固定参数一支，16 种引擎其余通道仍自研；⚠ dast/vulnerabilities/ssti/* 需 -dast ⇒ 恒不执行'),
    # 2026-11-22 批次6 核对：generic-blind-xxe（vulnerabilities/generic/，high）与引擎 OOB 盲打线
    # 同事实（模式C）——但必须与引擎共用 interactsh_domain 门控（未配则模板永不命中）；
    # 带内回显线库内无模板仍自研。
    # 2026-11-22 批次11 核对：generic-blind-xxe（http/vulnerabilities/generic/，high）通道与引擎 OOB 盲打线
    # 同一事实 ⇒ 模式C；但判据纯 interactsh 回连，本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加
    # -no-interactsh ⇒ 加载但恒不命中 = 假覆盖 ⇒ 不作背书（结论方向 NOT）。
    # ⚠ generic-xxe 在 dast/vulnerabilities/xxe/（需 -dast ⇒ 恒不执行）⇒ 不背书。
    # 带内回显线库内无模板 ⇒ 自研；引擎 OOB 实判走自研本机 selfhost 回环（core/oob_channel.py）。
    'xxe': ('partial', 'nuclei', 'generic-blind-xxe（generic/ high，模式C 通道但判据纯 interactsh 盲打；本机 NUCLEI_NO_INTERACTSH=1 ⇒ 生产链 -no-interactsh ⇒ 恒不命中=假覆盖 ⇒ 不作背书/结论 NOT）；⚠ generic-xxe 在 dast/ 需 -dast ⇒ 恒不执行；带内回显线库内无模板仍自研'),
    # 2026-11-22 批次10 核对：nuclei 侧 SSRF 的 OAST 模板（oob-param-based-interaction /
    # xmlrpc-pingback-ssrf 等）判据**纯 interactsh** ⇒ 本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加
    # -no-interactsh ⇒ 模板加载但恒不命中 ⇒ 模式C 背书永不生效（假覆盖）。平台真正的 OOB 通道是
    # 自研本机 selfhost 回环（core/oob_channel.py enable_local_oob），与 nuclei 无关 ⇒ 结论仍以自研为主。
    'ssrf': ('partial', 'nuclei + interactsh', 'nuclei OAST 模板（oob-param-based-interaction 等）判据纯 interactsh ⇒ 本机 -no-interactsh 恒不命中=背书失效；OOB 实判走自研本机 selfhost 回环（core/oob_channel.py）；内网可达性推导仍自研'),
    # 2026-11-22 批次3 核对：vulnerabilities 的 ldap 64 条全为 log4shell JNDI CVE
    # （LDAP 作 RCE 向量≠LDAP filter 注入）⇒ 无 LDAP 注入模板，NOT。
    # 2026-11-22 批次11 核对：库内 ldap 相关模板 14 条，逐条看全是**另一事实**——http/cves 产品 CVE
    # （LDAP 作 RCE 向量）、LDAP 管理面板暴露（exposed-panels/ldap-account-manager-panel、
    # phpldapadmin-panel、misconfiguration/unauth-ldap-account-manager）、域信息泄露
    # （exposures/files/glpi-status-ldap-domain-disclosure）、产品 XSS（phpldapadmin-xss、ldap-wp-login-xss）
    # ⇒ 无 LDAP filter 注入判定模板 ⇒ NOT。
    'ldap': ('partial', '（无 LDAP 注入模板，NOT）', '库内 ldap 命中 14 条全是另一事实：http/cves 产品 CVE（LDAP 作 RCE 向量）+ LDAP 管理面板暴露（ldap-account-manager-panel / phpldapadmin-panel / unauth-ldap-account-manager）+ 域信息泄露（glpi-status-ldap-domain-disclosure）+ 产品 XSS（phpldapadmin-xss / ldap-wp-login-xss）⇒ 无 LDAP filter 注入模板 ⇒ LDAP 注入判定纯自研'),
    # 2026-11-22 批次11 核对：全库文件名含 xpath 的模板 0 条（此前命中的 2 条 cucm 是 XML API 枚举，
    # 属 "xml" 子串误撞）⇒ 无 XPath 注入模板 ⇒ NOT，XPath 注入判定纯自研。
    'xpath_injection': ('partial', '（无 XPath 注入模板，NOT）', '全库 0 条 xpath 模板（实测文件名检索 0 命中）；此前命中的 2 条 cucm 是 XML API 枚举（"xml" 子串误撞）⇒ XPath 注入判定纯自研'),
    # 2026-11-22 批次9 核对：全库 0 条 server-side include 模板 ⇒ 无同类模板，NOT。
    'ssi_injection': ('partial', '（无SSI注入模板，NOT）', '全库 0 条 server-side include 模板 ⇒ SSI 注入判定纯自研'),
    # 2026-11-22 批次9 核对：仅 expressionengine-detect（technologies/）与
    # expression-engine-exception（exposures/logs/，错误页 info）⇒ 均非注入判定，NOT。
    'el_injection': ('partial', '（无EL注入模板，NOT）', '仅 expressionengine-detect 与 expression-engine-exception（错误页 info）⇒ 非注入判定，EL 注入纯自研'),
    # 2026-11-22 批次9 核对：可用模板为 crlf-injection-generic（http/vulnerabilities/generic/，low，
    # matcher 与 dast 版逐字相同）⇒ 已加入低档文件线；dast/vulnerabilities/crlf/ 那条需 -dast ⇒ 恒不执行。
    'crlf': ('partial', 'nuclei', 'nuclei crlf-injection-generic（http/vulnerabilities/generic/，low；matcher 与 dast 版逐字相同，已加入低档文件线与 TLS 线）——已接线（模式C，2026-11-23）：同 origin+CRLF→响应头注入汇点背书「响应拆分/编码绕过」行；⚠ dast/vulnerabilities/crlf/ 需 -dast ⇒ 恒不执行'),
    'hpp': ('none', '', '业界无通用开源实现（参数污染靠手工）'),
    'nosql': ('none', '', 'nosqlmap 维护停滞，未可达成熟度'),
    # 2026-11-22 批次11 核对：smartbi-deserialization（http/vulnerabilities/smartbi/，high；body 含
    # "H~CxOm~"）⇒ 产品线同一事实 ⇒ 模式C，CVE 线放行；shiro-deserialization-detection
    # （severity=unknown）⇒ 任何 severity 白名单不可达；通用 CWE-502 模板全在 http/cves/ ⇒ 默认不加载。
    # ⇒ 通用反序列化（pickle / O:/rO0AB 特征）判定纯自研；模板族只背书产品线。
    'deserialization': ('partial', 'nuclei / ysoserial（载荷生成）', 'smartbi-deserialization（http/vulnerabilities/smartbi/，high；body 含 "H~CxOm~"，模式C，CVE 线放行）——仅产品线；⚠ shiro-deserialization-detection（severity=unknown）⇒ 不可达；通用 CWE-502 模板全在 http/cves ⇒ 默认不加载 ⇒ 通用反序列化判定纯自研（ysoserial 只作载荷生成）'),
    # 2026-11-22 批次9 核对：库内 .NET 反序列化命中全是 CVE 专用
    # （http/cves/2026/CVE-2026-58644、2025/CVE-2025-{49533,53770,53771}、2021/CVE-2021-{26295,35464}）
    # ⇒ 无通用 .NET 反序列化模板；cves 目录默认不加载 ⇒ NOT。
    'dotnet_deserialization': ('partial', '（无通用.NET反序列化模板，NOT）', '库内命中全为 CVE 专用（http/cves/），cves 目录默认不加载 ⇒ .NET 反序列化通用判定纯自研'),
    # 2026-11-22 批次9 核对：http/vulnerabilities/fastjson/ 8 条（fastjson-1-2-{24,41,42,43,47,62,67,68}-rce）
    # 全 critical，但判据纯 interactsh DNS 回连；本机 .env:278 NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加 -no-interactsh
    # ⇒ 8 条恒不命中 = 假覆盖；引擎判 autoType 载荷回显指纹（framework_zero_day_engines.py:482-485）纯自研。
    'fastjson_deserialization': ('partial', 'nuclei', '8 条 critical 全靠 interactsh 回连；本机 NUCLEI_NO_INTERACTSH=1 ⇒ 恒不命中=假覆盖；引擎 autoType 回显指纹纯自研'),
    # 2026-11-22 批次10 核对：官方 CVE-2021-44228 / CVE-2021-45046 在 http/cves/2021/（默认不加载）
    # 且判据纯 interactsh ⇒ 双重失效；http/vulnerabilities/ 下 41 条产品线 log4j 模板同样纯 interactsh
    # ⇒ 加载但恒不命中。库内**无带内 Log4Shell 判据模板**（log-properties 只指纹配置；jolokia-logback
    # 判的是 Jolokia/Logback JMX 暴露 ≠ Log4Shell 事实）⇒ 引擎三层自研（lookup 内联回显指纹 + 时序
    # 侧信道 + 本机 selfhost 回环）⇒ 档位由 full 下调 partial。
    'log4shell': ('partial', '自研', 'nuclei 官方 Log4Shell 模板判据纯 interactsh 且官方两条在 http/cves 默认不加载 ⇒ 本机恒不命中=假覆盖；库内无带内替代模板 ⇒ 引擎 lookup 内联回显指纹 + 时序侧信道 + 本机 selfhost 回环三层自研'),
    # 2026-11-22 批次9 核对：struts-ognl-console.yaml severity=unknown ⇒ 任何 -severity 白名单都不可达；
    # 真正的 OGNL 模板在 http/cves/{2017/CVE-2017-5638,2018/CVE-2018-11776}（critical），而 cves 目录默认不加载 ⇒ NOT。
    'struts2_ognl': ('partial', '（无通用Struts2 OGNL模板，NOT）', 'struts-ognl-console severity=unknown ⇒ 任何 severity 白名单不可达；真模板在 http/cves/ 默认不加载 ⇒ Struts2 OGNL 判定纯自研'),
    # 2026-11-22 批次9 核对：CVE-2022-22965（http/cves/2022/，critical）判据是 interactsh 回连（真打 JSP webshell），
    # 与引擎「class.module 参数引起 Spring 绑定异常」（报错指纹）不同事实 ⇒ 只能模式C；需定向 -id 行放行
    # http/cves/2022/CVE-2022-22965.yaml；且本机 -no-interactsh ⇒ 恒不命中。
    'spring4shell': ('partial', 'nuclei', 'CVE-2022-22965（http/cves/2022/，critical）OAST 回连 vs 引擎 class.module 报错指纹 ⇒ 模式C；需定向行放行且本机 -no-interactsh ⇒ 恒不命中'),
    # 2026-11-22 批次9 核对：springboot-gateway（http/misconfiguration/springboot/，medium）要求响应头 application/json
    # 且只探 2 条路径；引擎探 3 条路径 + JSON 解析 ⇒ 模板结论不是引擎结论的超集 ⇒ 只能模式C。
    'spring_cloud_gateway': ('partial', 'nuclei', 'nuclei springboot-gateway（http/misconfiguration/springboot/，medium）覆盖面窄于引擎（要求 application/json 响应头 + 2 路径 vs 引擎 3 路径）⇒ 已接线（模式C，2026-11-22）：只在同一路径上给引擎行补工具出处，不改档位、不闭嘴；暴露面板线已放行 misconfiguration'),
    # 2026-11-22 批次9 核对：shiro-detect（http/technologies/，info）与引擎「rememberMe=deleteMe」指纹同一通道同一事实
    # ⇒ 已按模式C 接线（VERIFIED_TEMPLATE 有行）；CVE-2016-4437 刻意不接（interactsh + 默认密钥 ⇒ 恒不命中）。
    'shiro_rememberme': ('partial', 'nuclei', 'nuclei shiro-detect（模式C，已接线；http/technologies/ info 由 TLS 索引线放行）；CVE-2016-4437 不接——interactsh+默认密钥 ⇒ 恒不命中'),
    # 2026-11-22 批次9 核对：全库 0 条 ViewState MAC 校验模板（enablemacvalidation / mac validation 均 0 命中）⇒ NOT。
    'view_state': ('partial', '（无ViewState模板，NOT）', '全库 0 条 ViewState MAC 校验模板 ⇒ ViewState 反序列化判定纯自研'),
    'spring_actuator': ('full', 'nuclei', 'nuclei exposed-panels/spring-actuator 模板'),
    'swagger_api_doc': ('full', 'nuclei', 'nuclei exposures/swagger 模板（1575 条 panels 内）'),
    'prometheus_metrics': ('full', 'nuclei', 'nuclei exposed-panels/prometheus-exposed-panel'),
    'admin_console_exposure': ('full', 'nuclei', 'nuclei exposed-panels 大类'),
    'confluence_exposure': ('full', 'nuclei', 'nuclei exposed-panels 大类'),
    'nacos_exposure': ('full', 'nuclei', 'nuclei exposed-panels 大类'),
    'solr_exposure': ('full', 'nuclei', 'nuclei exposed-panels 大类'),
    'backup_file_leak': ('full', 'nuclei', 'nuclei exposures 707 条覆盖备份文件'),
    'source_code_leak': ('partial', 'nuclei', 'nuclei exposures 覆盖常见 .git/.svn；混淆目录仍自研'),
    # 2026-11-22 批次11 核对：清单/源码暴露族 git-config（medium）/ exposed-svn（medium）/ svn-wc-db
    # （medium）/ exposed-gitignore（info）/ ds-store-file（low）/ idea-folder-exposure（info），均在
    # http/exposures/configs 与 http/exposures/files ⇒ 暴露面板线放行 ⇒ 模式C。
    # .env 一支另有 generic-env（http/vulnerabilities/generic/，high，CVE 线放行，批次7 已按模式A 背书）——
    # 实测库内确有该模板 ⇒ .env 不属于「无模板」；⚠ .aws/.ssh/.bash_history 等仍无模板 ⇒ 覆盖面窄于引擎。
    'info_leak': ('partial', 'nuclei', 'git-config / exposed-svn / svn-wc-db（medium）/ exposed-gitignore / idea-folder-exposure（info）/ ds-store-file（low），均在 http/exposures/configs 与 http/exposures/files ⇒ 暴露面板线放行 ⇒ 模式C；.env 另由 generic-env（generic/ high，CVE 线放行，批次7 模式A）覆盖 ⇒ 实测 .env 有模板；⚠ .aws/.ssh/.bash_history 无模板 ⇒ 覆盖面窄于引擎，业务语义泄露自研'),
    # 2026-11-22 批次11 核对：js-libraries-detect 在 headless/technologies/（info；需 -headless ⇒ 生产链
    # 恒不执行 = 假覆盖）；JS 框架「版本→CVE 映射」类模板全在 http/cves/ ⇒ 默认不加载；
    # http/technologies/ 下指纹模板多为 info ⇒ 被 CVE 线 severity=critical,high 滤掉（TLS 索引线只放行
    # shiro-detect 等少数文件）⇒ 无同事实模板 ⇒ NOT；即便命中 js-libraries-detect 也只做版本指纹，不做 CVE 映射。
    'js_library_cve': ('partial', '（无JS库版本CVE模板，NOT）', 'js-libraries-detect 在 headless/technologies/（info，需求 -headless ⇒ 生产链恒不执行=假覆盖）；JS 框架 CVE 映射模板全在 http/cves ⇒ 默认不加载；http/technologies/ 指纹模板多 info ⇒ 被 CVE 线 critical,high 滤掉 ⇒ 无版本→CVE 映射模板，结论 NOT ⇒ 版本→CVE 判定纯自研'),
    # 2026-11-22 批次9 核对：全库 0 条版本区间模板（version_lt / version_gte 均 0 命中）⇒ 无同类模板，NOT。
    'backend_component_cve': ('partial', '（无版本区间模板，NOT）', '全库 0 条 version_lt/version_gte 版本区间模板 ⇒ 后端组件版本判定纯自研'),
    # 2026-11-22 批次9 核对：清单暴露模板共 25 个（http/exposures/configs 8 + http/exposures/files 16 +
    # http/misconfiguration 1 个 typo3-composer；面板线切片含 http/exposures 与 http/misconfiguration ⇒ 25/25 均可加载），
    # 只覆盖「清单文件暴露」一支，不覆盖 DANGEROUS_PACKAGES 版本判定 ⇒ 模式C（仅暴露通道）。
    'dependency_manifest': ('partial', 'osv-scanner（未声明）', 'SBOM 级 CVE 应走 osv/grype；nuclei 只覆盖清单暴露一支（25 个清单暴露模板，25/25 均在暴露面板线切片内）——已接线（模式C，2026-11-22）：只给「依赖清单泄露（依赖审计：信息暴露）」行补工具出处，危险依赖版本行不背书（模板判不了版本区间）；pom.xml、go.sum、poetry.lock、uv.lock、flake.lock、mix.lock、ivy.xml、*.csproj、build.gradle、environment.yml 等清单无模板 ⇒ 版本/危险依赖判定纯自研'),
    # 2026-11-22 批次8（实文核对）：http-trace 与引擎 OPTIONS→Allow→TRACE 同一判据；info 不降 Medium。
    # ⚠ http/miscellaneous/http-trace.yaml 不在 phases_recon.py 任何 template_dirs ⇒ 补文件行前属假覆盖。
    # 2026-11-22 批次8（实文核对）：路径归一化一支与两模板同事实（403→200 业务内容）⇒ 模式C；
    # 放行线=暴露面板线含 http/misconfiguration（severity 含 low/info、exclude_severity=""）。
    'subdomain_takeover': ('full', 'nuclei', 'nuclei http/takeovers 73 条模板'),
    # 工具名要写**类体里真能出现的名字**：检测按空格整体匹配，'nuclei ssl' 这种短语永远对不上
    # （同一个坑在 container_platform_exposure 上踩过一次）⇒ 明明已接也显示未接线。
    # testssl 未接线（不在治目调用点里），不要写进来。
    'tls_security': ('partial', 'nuclei', 'nuclei ssl 六件套已按模式C 背书；2026-11-23 修复 TLS 线 exclude_severity 漏传（info 档此前被默认排除）+ 死键 tls_cert_mismatch 改名 tls_cert_hostname_mismatch；密码套件矩阵仍由引擎自研（tls-version/deprecated-tls 无 matcher）'),
    'dns_security': ('partial', 'nuclei dns', 'nuclei dns 31 条'),
    'cors': ('partial', 'nuclei', 'nuclei cors-misconfig——已接线（模式C，2026-11-23）：同 origin 背书「CORS Origin 反射」且 ACAC:true 行（模板 matcher 要求反射+凭据）；通配/白名单/null/方法/头/Max-Age 仍自研'),
    # 2026-11-22：websocket_security 引擎（CSWSH）首次被抽取到（AnnAssign 盲点修复）。
    # 实文核对：库内无同事实模板（switch-protocol 只判端点存在）⇒ NOT，档位照旧 full 自研。
    'websocket_security': ('full', '自研', 'CSWSH 任意 Origin 接受判定；库内无同事实模板（NOT）'),
    # 2026-11-22：AnnAssign 盲点修复后新抽取的 4 个引擎——纯自研（无对应 nuclei 模板）
    # 2026-11-22 批次8 核对：NOT（chroma/swagger 是产品 API 暴露、nginx-api-traversal 是路径穿越、
    # 2026-11-22 批次8 核对：NOT（库内无多层编码剥离检测器；polyglot 仅产品面板；dast cmdi polyglot 是 OOB 盲注）。
    # 2026-11-22 批次8 实文核对：路径归一化一支与 nginx-status-403-bypass / apache-tomcat-manager-path-normalization
    # 2026-11-22 批次8 核对：NOT（dast/ 与 http/ 搜 second.order/state.machine 全 0 hits；
    'state_chain': ('partial', 'none', 'NOT：无同事实模板（批次8 实文核对）；二阶/越序判定纯自研'),
    'parsing_shadow': ('partial', 'nuclei', 'nuclei nginx-status-403-bypass + apache-tomcat-manager-path-normalization（模式C；http/misconfiguration/ low+info，面板线放行）；鉴权语义分歧/HPP 仍自研'),
    'deep_chimera': ('partial', 'none', 'NOT：无同事实模板（批次8 实文核对）；多层编码剥离判定纯自研'),
    'api_version': ('partial', 'none', 'NOT：无同事实模板（批次8 实文核对）；跨版本端点共存/头降级判定纯自研'),
    'base': ('none', 'none', 'BaseEngine 基类声明位（非引擎，不含检测逻辑）'),
    # 2026-11-22：AnnAssign 盲点修复后新抽取的 4 个引擎（api_version/deep_chimera/
    # parsing_shadow/state_chain）——均为纯自研判定（无对应 nuclei 模板），档位 partial/none。
    # base.py:646 的 "base" 是 BaseEngine 基类本身，不是引擎，已在 file_map 排除。
    # 2026-11-22 批次5：host-header-injection（info，{{randstr}}.tld 回显 AND 200）与引擎反射线
    # 同事实同判据（模式C）；重定向劫持/密码重置/vhost 线库内无模板仍自研；OOB 两模板不同事实不接。
    'host_header': ('partial', 'nuclei', 'host-header-injection（generic/ info，TLS 线放行）——已接线（模式C，2026-11-22）：同源背书「Host 头反射」行；重定向/重置/vhost 自研'),
    # 2026-11-22 批次8 实文核对：http-trace 与引擎 OPTIONS→Allow→TRACE 同一事实 ⇒ 模式C；
    # 2026-11-22 批次11 核对：http-trace（http/miscellaneous/http-trace.yaml，info；matcher=①TRACE 响应体
    # 含 "TRACE / HTTP" ②OPTIONS 的 Allow 头含 TRACE）⇒ 与引擎 TRACE/Allow 通道同一事实 ⇒ 模式C；
    # 低档文件线（severity low,info）显式列入该文件 + http/miscellaneous 整目录 ⇒ 可放行。
    # ⚠ 覆盖窄于引擎：模板只判 TRACE，不判 PUT/DELETE ⇒ 动词篡改其余支仍自研。
    'verb_tampering': ('partial', 'nuclei', 'http-trace（http/miscellaneous/，info；TRACE/OPTIONS ⇒ body 含 "TRACE / HTTP" 或 Allow 头含 TRACE）——已接线（模式C，2026-11-22）：同源背书「TRACE 开启」行；低档文件线放行该文件与 http/miscellaneous 整目录；模板只判 TRACE，不判 PUT/DELETE ⇒ 覆盖面窄于引擎，其余支仍自研'),
    # 2026-11-22 批次11 核对：全库文件名含 cache-deception 的模板 0 条；cache 类模板全是**另一事实**——
    # http/fuzzing/cache-poisoning-fuzz、generic/cache-poisoning(+xss)、akamai/cdn 缓存投毒
    # ⇒ 缓存投毒 ≠ 缓存欺骗 ⇒ 无同事实模板 ⇒ NOT。
    'web_cache_deception': ('partial', '（无 Web 缓存欺骗模板，NOT）', '全库 0 条 cache deception 模板；cache 类命中全是另一事实（http/fuzzing/cache-poisoning-fuzz、generic/cache-poisoning(+xss)、akamai/cdn 缓存投毒）⇒ 缓存欺骗判定纯自研'),
    'http2_ws': ('partial', 'nuclei', 'nuclei http2/websocket 模板'),
    # 2026-11-22 批次5：cl-te（A，与引擎 CL.TE marker 回显同事实）+ te-cl（C，补引擎未测变体）；
    # smuggling/ 不在任何既有线 ⇒ 低档线已补两文件；h2c 线库内无通用模板自研。
    'request_smuggling': ('partial', 'nuclei', 'cl-te-http-smuggling（smuggling/ low，TLS/低档线双线放行）——已接线（模式C，2026-11-23）：同 origin 背书「CL.TE确认」行（含边缘页 Info 变体）；te-cl 引擎无 TE.CL 探针行不接；h2c 自研'),
    # request_smuggling VT（2026-11-23 接线）：cl-te-http-smuggling.yaml severity=low，matcher=POST CL+TE 冲突 ⇒ 第二响应含 Unrecognized method GPOST（CL.TE desync 确认）；引擎走私前缀回显/连接污染 = 同一命题；疑似行（超时推断）与 h2c 行不背书；模板 low 不降引擎 Critical
    # 2026-11-22 批次11 核对：http/misconfiguration/graphql/ 共 9 条——alias-batching / array-batching /
    # get-method / field-suggestion / directive-overloading（info）、graphiql-exposure / graphql-voyager /
    # apollo-sandbox（low）、graphql-playground（unknown ⇒ 任何 severity 白名单都不可达）。
    # info/low 由暴露面板线（http/misconfiguration）放行 ⇒ 模式C。
    # ⚠ 覆盖窄于引擎：无 introspection 判定模板、无注入测试 ⇒ introspection/注入面仍自研
    # （graphql_introspection 引擎已按同型回退为自研）。
    'graphql': ('partial', 'nuclei', 'http/misconfiguration/graphql/ 9 条：alias-batching / array-batching / get-method / field-suggestion / directive-overloading（info）+ graphiql-exposure / graphql-voyager / apollo-sandbox（low）+ graphql-playground（unknown ⇒ 不可达）；info/low 由暴露面板线放行 ⇒ 已接线（模式C，2026-11-23，origin 级背书批量/建议/端点发现行）；无 introspection 模板、无注入测试 ⇒ 覆盖面窄于引擎'),
    # 2026-11-22 假覆盖回退（批次3 超纲发现）：全 http/ 树 grep introspection|__schema
    # 只有产品 CVE 与 field-suggestion/technologies 指纹——无 introspection 判定模板。
    # 与 springboot-actuator(:174) 回退同型：切片"满足"但模板永不加载 ⇒ 静默漏报。
    'graphql_introspection': ('full', '自研', '库内无 introspection 判定模板（原 MAP 假覆盖，已回退）'),
    # 2026-11-22 批次4 核对：jwt-token 只是 extractor（判披露≠可伪造）；genieacs 是产品
    # 固定端点 ⇒ 无 JWT 攻击判定模板，NOT（同 graphql_introspection 回退）。
    # 2026-11-22 批次11 核对：genieacs-default-jwt（http/misconfiguration/genieacs-default-jwt.yaml，high；
    # 固定默认密钥 ⇒ body 含 "provision":/"provisionArgs": 与 JWT Secret 提示）⇒ 产品默认密钥这一支同一
    # 事实 ⇒ 模式C；high 由 CVE 线（http/ 全部二级目录剔 cves）与暴露面板线放行。
    # ⚠ 通用弱密钥/alg:none/KID/JKU 模板只在 http/cves/ ⇒ 默认不加载；jwt-token（http/exposures/tokens/
    # generic/，severity=unknown 且无 matcher）⇒ 任何 severity 白名单不可达 ⇒ 两条都不背书。
    'jwt': ('partial', 'nuclei', 'genieacs-default-jwt（http/misconfiguration/，high；固定默认密钥 ⇒ body 含 provision/provisionArgs 与 JWT Secret 提示，模式C，CVE 线 + 暴露面板线放行）；⚠ 通用弱密钥/alg:none/KID/JKU 模板只在 http/cves ⇒ 默认不加载；jwt-token（http/exposures/tokens/generic/，severity=unknown 且无 matcher）⇒ 任何 severity 白名单不可达 ⇒ 不背书；JWT 攻击判定主体仍自研'),
    # 2026-11-22 批次4：oauth-authorization-server-exposure（http/miscellaneous/，info，
    # RFC 8414 元数据端点）接 TLS 索引线 + 低档文件线（模板文件粒度 -t，index-only 模式C）。
    'oauth': ('partial', 'nuclei', 'oauth-authorization-server-exposure（info，TLS/低档线放行）——已接线（模式C，2026-11-23）：origin 级背书「OAuth 端点发现」行（同 graphql graphiql-exposure 先例）；ssrf-via-oauth-misconfig（medium，interactsh）刻意不接——两条线 severity=low,info 滤掉 medium ⇒ 永不命中的假覆盖（springboot-actuator 同型）；OAuth 授权流语义判定仍自研'),
    'session': ('none', '', '会话固定/过期语义绑业务'),
    'password_reset': ('none', '', '业务流程相关'),
    # 2026-11-22 批次11 核对：gitlab-api-user-enum（medium）/ gitlab-user-enum（info）/ gitea-userenum
    # （low，位于 http/misconfiguration/gitea-userenum.yaml）/ drupal-user-enum-ajax（info），全在
    # http/misconfiguration/ ⇒ 暴露面板线放行 ⇒ 模式C。
    # ⚠ 覆盖窄于引擎：只覆盖单产品 API/后台枚举，通用登录表单响应差分与时序差分无模板 ⇒ 仍自研。
    'auth_enumeration': ('partial', 'nuclei', 'gitlab-api-user-enum（medium）/ gitlab-user-enum（info）/ gitea-userenum（low）/ drupal-user-enum-ajax（info），均在 http/misconfiguration/ ⇒ 暴露面板线放行 ⇒ 模式C；只覆盖单产品 API 枚举，通用登录表单响应/时序差分无模板 ⇒ 覆盖面窄于引擎'),
    'weak_credential': ('partial', 'nuclei default-logins', 'nuclei 默认口令模板 307 条可作主判据；我们的基线差分可作补充'),
    'idor': ('none', '', '需业务语义与双身份，无通用工具'),
    'idor_dual_session': ('none', '', '同上（这是我们的护城河）'),
    'mass_assignment': ('none', '', '无通用工具'),
    # 2026-11-22 批次11 核对：exposed-jquery-file-upload（http/misconfiguration/，critical；GET
    # /jquery-file-upload/server/php/ ⇒ body 以 {"files": 开头 + text/plain）与 exposed-file-upload-form
    # （http/miscellaneous/，info；页面含 type="file" 且 id="file"）⇒ 「暴露上传面」这一支同一事实 ⇒ 模式C；
    # critical 由 CVE 线放行，info 由低档文件线放行。
    # ⚠ 覆盖窄于引擎：模板只判「暴露表单/端点」，不测文件类型与内容校验 ⇒ 任意上传接受+回访验证仍自研。
    'file_upload': ('partial', 'nuclei', 'exposed-jquery-file-upload（http/misconfiguration/，critical；body 以 {"files": 开头）+ exposed-file-upload-form（http/miscellaneous/，info；页面含 type="file"）⇒ 模式C（CVE 线 + 低档文件线放行）；模板只判「暴露表单/端点」，不测文件类型与内容校验 ⇒ 覆盖面窄于引擎'),
    'form_post_probe': ('none', '', '表单语义相关，无通用工具'),
    'form_stored_xss': ('none', '', '存储型 XSS 需回读验证，无通用工具'),
    'stored_tracker': ('none', '', '存储跟踪是自研基础设施'),
    'business_logic': ('none', '', '业界无通用开源实现（ZAP/Burp 靠人）'),
    'business_probe': ('none', '', '同上'),
    'metamorphic': ('none', '', '自研元变换判据'),
    'sequence_chain': ('none', '', '多步序列/幂等重放无通用工具'),
    'rate_limit': ('none', '', '无通用工具（需业务配额语义）'),
    'ot_probe': ('none', '', '工控协议探测，自研'),
    'llm_injection': ('none', '', 'LLM 提示注入评测无工业工具'),
    'llm_agent_injection': ('none', '', '同上'),
    'playbook_gen': ('none', '', '编排层，自研'),
    # 2026-11-22 批次11 核对：全库 0 条 PE/ELF/Mach-O/APK/DEX/YARA 静态分析模板（文件名检索 0 命中；
    # files/malware/dexter-malware.yaml 之类与静态分析无关）⇒ nuclei 侧无同事实模板 ⇒ NOT。
    're_static': ('partial', '（无静态分析模板，NOT）', '全库 0 条 PE/ELF/Mach-O/APK/DEX/YARA 静态分析模板 ⇒ nuclei 侧无同事实模板 ⇒ NOT；二进制/APK 静态判定纯自研（源码侧另走 SAST：semgrep / codeql，治目已声明 capability=sast）'),
    # 2026-11-22 批次11 核对：http/fuzzing/ 12 条全是 **HTTP 层** fuzz（header-command-injection /
    # cache-poisoning-fuzz / linux-lfi-fuzzing / windows-lfi-fuzzing / prestashop-module-fuzz / waf-fuzz /
    # mdb-database-file / ssrf-via-proxy / wordpress-* / xff-403-bypass），不是协议层畸形报文；
    # network/ 下 fuzz 模板 0 条 ⇒ 无同事实模板 ⇒ NOT。ffuf 是目录爆破（治目 capability=dir_brute），
    # 也不是协议层畸形报文 fuzz ⇒ 协议层 fuzz 判定纯自研。
    'protocol_fuzz': ('partial', '（无协议层 fuzz 模板，NOT）', 'http/fuzzing/ 12 条全是 HTTP 层 fuzz（header-command-injection/cache-poisoning-fuzz/linux-lfi-fuzzing/windows-lfi-fuzzing/prestashop-module-fuzz/waf-fuzz/mdb-database-file/ssrf-via-proxy/wordpress-*/xff-403-bypass），network/**/fuzz 实测 0 条 ⇒ 无协议层畸形报文模板 ⇒ NOT；ffuf 是目录爆破（capability=dir_brute）≠ 协议 fuzz ⇒ 协议层 fuzz 判定纯自研'),
    'css_exfiltration': ('none', '', '无通用工具'),
    'jsonp_hijacking': ('none', '', '无通用工具'),
    # 2026-11-22 批次11 核对：唯一原型污染模板 prototype-pollution-check 在 headless/（medium）；nuclei 执行
    # headless 模板需 -headless，而生产链 args 从不传该开关 ⇒ 恒不执行 = 假覆盖 ⇒ 不背书 ⇒ NOT。
    'prototype_pollution': ('partial', '（无原型污染模板，NOT）', '唯一模板 prototype-pollution-check 在 headless/（medium）；生产链从不传 -headless ⇒ 恒不执行=假覆盖 ⇒ 不背书/结论 NOT ⇒ 原型污染判定纯自研'),
    'dom_clobbering': ('none', '', '无通用工具'),
    'dns_rebinding': ('none', '', '需自建 DNS，无通用工具'),
    'cross_subdomain': ('none', '', '跨子域信任关系自研'),
    # 2026-11-24 R11：契约/IDOR 端点级引擎登记（无现成工具等价实现）
    'authz_idor': ('none', '', '授权越权双会话判定自研（需双身份会话上下文，无通用工具等价）'),
    'schema_fuzz': ('none', '', 'OpenAPI 契约驱动 fuzz 自研（无现成开源等价实现）'),
    # 2026-12-11 R10.10：Session-A 三引擎登记（存储型链路自研，无现成工具等价）
    'stored_param_chain': ('none', '', '存储型参数链自研（无现成开源等价实现）'),
    'second_order_injection': ('none', '', '二次注入存储型自研（无现成开源等价实现）'),
    'redis_unauth': ('none', '', 'Redis RESP 只读探针自研（PING/INFO/DBSIZE，无现成开源等价）'),
    # 2026-12-14 R16：UA 门禁差异引擎（基线 UA vs 特权 UA 响应差分自研）
    'ua_gate': ('none', '', 'UA 门禁差分探测自研（基线 vs picobrowser/googlebot 响应差异，无现成工具等价）'),
    # 2026-11-22 批次11 核对：模式A：未授权暴露面板模板族覆盖 docker registry / k8s API / etcd /
    # prometheus / grafana / solr / confluence，覆盖面 ≥ 引擎规则集 ⇒ 工具优先。
    # 实测明细：docker-registry（medium）/ kubernetes-pods-api（critical）/ unauth-etcd-server（high）/
    # prometheus-unauth（high）/ grafana-unauth-access（high）/ solr-admin-query（high，位于
    # http/misconfiguration/solr-query-dashboard.yaml，另有 http/exposed-panels/solr-panel-exposure info）/
    # confluence-dashboard（low），均在 http/misconfiguration 与 http/exposed-panels ⇒ 暴露面板线放行。
    # 引擎规则集（core/data/exposure_rules.yaml）实测为 Nacos / Apache Solr / Atlassian Confluence /
    # Prometheus 四条 ⇒ 模板族多出 docker registry / k8s API / etcd / grafana，Nacos 面另有
    # nacos-authentication-bypass（critical, http/misconfiguration/）覆盖 ⇒ 重叠 solr/confluence/prometheus。
    # ⚠ 窄处：confluence-dashboard 只判 dashboard 页，引擎还探 /rest/api/content?limit=1 内容读取面。
    # 2026-11-23 接线：exposure_fingerprint 已按模式C 接线（7 个同事实模板，精确 id 收口）
    # 原「模式A 覆盖≥引擎」结论作废——面板线实测 matched=0 会假阴性（2026-11-19 prometheus 实测）。
    'exposure_fingerprint': ('full', 'nuclei', '已接线（模式C，2026-11-23）：7 个同事实模板（nacos-auth-bypass/nacos-authentication-bypass/nacos-info-leak/solr-admin-query/solr-panel-exposure/prometheus-metrics/prometheus-log）按 origin+端点级路径相等背书，切片=面板线三切片；已核对明细 docker-registry(medium)/kubernetes-pods-api(critical)/unauth-etcd-server(high)/prometheus-unauth(high)/grafana-unauth-access(high)/solr-admin-query(high)/confluence-dashboard(low)，均在 http/misconfiguration+http/exposed-panels ⇒ 暴露面板线放行；只补 judged_by/template_id/tool_severity/tool_endorsement_scope(same-endpoint)，不改档位、不新增条目、不闭嘴；Confluence 内容读取/AppLinks 与 Solr info/system 版本信息无同事实模板纯自研；intrusive 模板 nacos-create-user 与 dast 模板不接'),
    # 2026-11-22 批次11 核对：http/osint/phishing/ 共 400 条（severity=info 399 + 1 条未写 severity，0 条 critical/high），判的是
    # 「页面内容像某品牌」＝另一事实；http/osint 只在 CVE 线（critical,high）可达，而该目录全是 info
    # ⇒ 任何 severity 白名单都加载不到 ⇒ 与引擎「域名同形字/typosquat」不是同一事实 ⇒ NOT。
    'phishing_domain': ('partial', '（无同事实钓鱼域名模板，NOT）', 'http/osint/phishing/ 400 条（severity=info 399 + 1 条未写 severity，0 条 critical/high）且判「页面内容像某品牌」＝另一事实；http/osint 只在 CVE 线（critical,high）可达 ⇒ 该目录恒不可达 ⇒ 无同事实（同形字/typosquat 域名）模板 ⇒ NOT ⇒ 同形字域名枚举仍自研（dnstwist 未在治目声明）'),
    'mobile_static': ('full', 'MobSF / androguard', 'manifest/权限/flag 由工具给事实；自研解析器只留兜底'),
    'mobile_api': ('none', '', '移动 API 语义（BOLA/明文/令牌）无通用工具'),
    'container_security': ('full', 'trivy config / trivy k8s', '容器配置风险属 trivy 域；kube-hunter 已停维并指向 trivy'),
    # 工具名要写**类体里真能出现的名字**：检测是按空格整体匹配，'
    # 'nuclei exposed-panels' 这种短语永远对不上 ⇒ 明明已接也显示未接线（表在骗人）。
    'container_platform_exposure': ('full', 'nuclei', 'registry 目录枚举通道由 docker-registry 模板判；k8s /version 通道仍自研'),
    # 2026-11-22 批次11 核对：unauth-etcd-server（http/misconfiguration/kubernetes/，high；GET /v2/keys/
    # ⇒ body 含 "node":/"key":）⇒ 暴露面板线放行 ⇒ 模式C，但只判 etcd 一面。
    # ⚠ metadata-service-{aws,azure,gcp}（http/misconfiguration/proxy/，critical）判的是「代理转发型元数据
    # 滥用」，与引擎探**目标自身**元数据不是同一事实 ⇒ 不背书。
    # ⚠ cloud/ 目录 663 条模板不在生产链 _want（只有 http/ssl/dns/network）⇒ 恒不执行 = 假覆盖。
    'cloud_container_exposure': ('partial', 'nuclei / trivy k8s', 'unauth-etcd-server（http/misconfiguration/kubernetes/，high；GET /v2/keys/ ⇒ body 含 "node":/"key":，模式C，暴露面板线放行）——只判 etcd 一面；⚠ metadata-service-{aws,azure,gcp}（http/misconfiguration/proxy/，critical）判代理转发型元数据滥用 ≠ 目标自身元数据 ⇒ 不背书；⚠ cloud/ 663 条不在生产链 _want ⇒ 恒不执行=假覆盖；活体元数据探测仍自研'),
    'iac_misconfig': ('full', 'trivy config', '已接（适配器）'),
    # 2026-11-22 批次11 核对：graphql-alias-batching / graphql-array-batching（http/misconfiguration/
    # graphql/，info；alias 批处理要求 body 同时出现 6 个别名键，array 批处理要求同请求含 Query+Mutations）
    # ⇒ 暴露面板线放行 ⇒ 模式C，但只打 6 alias，远窄于引擎 100 alias DoS 量级。
    # ⚠ file-nginx-rate-limiting 在 file/ 协议目录（生产链 _want 不含 file）⇒ 恒不执行 ⇒ 不背书；
    # 库内无速率绕过 / JWT 重放模板 ⇒ 限流与重放面仍自研。
    'api_security': ('partial', 'kiterunner（未声明） / nuclei', 'graphql-alias-batching / graphql-array-batching（http/misconfiguration/graphql/，info；6 alias 批处理，模式C，暴露面板线放行）——覆盖面窄于引擎（引擎 100 alias DoS）；⚠ file-nginx-rate-limiting 在 file/ 协议目录 ⇒ 生产链恒不执行 ⇒ 不背书；无速率绕过/JWT 重放模板 ⇒ 限流与重放面仍自研'),
    'api_version_diff': ('none', '', '版本差异比对自研'),
    # 2026-11-22 批次11 核对：ldap-anonymous-login-detect（javascript/misconfiguration/ldap/，medium）/
    # ldap-metadata（javascript/enumeration/ldap/，info）/ smb-enum / smb-enum-domains
    # （javascript/enumeration/smb/，info）⇒ 全在 javascript/ 协议目录，生产链 _want 只有
    # http/ssl/dns/network ⇒ 恒不执行 = 假覆盖 ⇒ 不背书；且即便执行也只做匿名登录探测 + 元数据，
    # 不做域用户枚举。
    'ad_enum': ('partial', 'impacket / ldap3 / Certipy（未声明）', 'nuclei 侧 LDAP/SMB 枚举模板（ldap-anonymous-login-detect / ldap-metadata / smb-enum / smb-enum-domains）全在 javascript/ 协议目录 ⇒ 生产链 _want 不含 javascript ⇒ 恒不执行=假覆盖 ⇒ 不背书（且只做匿名登录+元数据，不做域用户枚举）；AD 枚举走 impacket/ldap3/Certipy（后两者未在治目声明），AD CS ESC1-17 未覆盖'),
    # 2026-11-22 批次5：cache-poisoning(+xss)（generic/ low/high）两阶段回放与引擎头反射线
    # 同事实（模式C）；欺骗/键污染/Cache-Control 静态线自研；akamai/cdn/varnish 产品变体不接。
    'cache_poison': ('partial', 'nuclei', 'cache-poisoning（generic/ low，TLS 线放行）——已接线（模式C，2026-11-22）：同源背书「缓存投毒-头反射」行；cache-poisoning-xss 与产品变体不接；欺骗/键污染/Cache-Control 静态线自研'),
    # 2026-11-22 批次6 核对：库内无「CSRF 防护缺失」判定模板——csrfguard-detect 判组件部署≠缺失，
    # 全树仅 2 条均不同事实 ⇒ nuclei 侧假覆盖撤回（同 cmdi/ldap/xpath 格式）。
    'csrf': ('partial', '（无 CSRF 防护缺失模板，NOT）', '有 token 即跳过/无 token 判定纯自研；csrfguard-detect 判组件部署≠缺失'),
    # 2026-11-22 批次12 核对：open-redirect-generic（http/vulnerabilities/generic/，medium）现由
    # medium 档定向 nuclei 线（phases_recon.py 的 _med_slices 含 'http/vulnerabilities'）真加载 ⇒ 不再是假覆盖。
    # 模板事实 = 根路径族 GET /<payload> ⇒ 3xx 且 Location 含 oast.me；引擎事实 = recon 端点 + 真实参数 ⇒ Location 含外部域名；
    # 两者 payload 域不同 ⇒ 不能按端点/参数名比对，只能按「同一主机 + 同一通道（Location 头）」对齐。
    # 模板只测 Location 头这一条通道 ⇒ Meta / JS / JSON 回显三通道不背书；模板档位 medium ⇒ Low「疑似」行不背书。
    # 接线点 = check() 的 Location 通道分支 + scan() 里 _emit_finding 之前 ⇒ 只补出处，不改档位、不闭嘴。
    'open_redirect': ('partial', 'nuclei', 'open-redirect-generic（http/vulnerabilities/generic/，medium）——已接线（模式C，2026-11-22）：只给 Location 通道行补工具出处，不改档位、不闭嘴；背书粒度=同一主机+同一通道（Location 头），Meta/JS/JSON 回显与 Low 疑似行不背书；⚠ dast/vulnerabilities/redirect/ 需 -dast ⇒ 恒不执行，不背书'),
    'race_condition': ('none', '', '并发竞态需业务语义（Turbo Intruder 是人工用法，非通用工具）'),
    # 2026-11-22 批次4 核对：缺失线/HSTS 弱值/CSP 弱值三个主判线可交 nuclei（A）：
    # http-missing-security-headers + weak-hsts-detect（阈值同值 31536000）+ weak-csp-detect
    # （引擎超集）全在 misconfiguration/ info 档，面板线放行；includeSubDomains 缺失、
    # Cookie 属性、Server 版本、综合评分仍自研 ⇒ 档位 full→partial。
    'security_headers': ('partial', 'nuclei / nikto', '缺失/弱值主判线交 nuclei（模式A）；includeSubDomains/Cookie/评分线自研'),
}


#: 人工核对过「模板测的是同一件事」的引擎 -> 核对结论（模板 id + 探测路径）。
#: 为什么单独一列：2026-11-19 三次撞车（prometheus 撞 /graph 面板 UI、admin 撞弱口令、
#: backup 撞备份产品登录页）说明「有工具名」不等于「有同类模板」。空 = 未核对，
#: 未核对就**不许**接工具（接了三问第①问就答不上）。
VERIFIED_TEMPLATE = {
    'iac_misconfig': 'trivy config 适配器（实测 2026-11-19: 本地 Dockerfile+特权 Pod ⇒ 24 条, 全部 judged_by=tool:trivy）',
    'request_smuggling': 'cl-te-http-smuggling.yaml（http/vulnerabilities/smuggling/，low）：matcher=第二响应含 GPOST（CL.TE desync）；判定性复现需前后端分离靶场，基线以 CHECK_ONLY 记录',
    # 2026-11-20 回退：模板在 http/technologies/（info），面板线不加载、CVE 线按 critical,high 滤掉
    # ⇒ 切片"满足"但永不加载 = 假覆盖 ⇒ 引擎静默闭嘴。保留记录以免下次又按 id 子串硬接。
    'spring_actuator': '（已回退 2026-11-20，假覆盖）模板 springboot-actuator 在 http/technologies/, severity=info，不在任何已跑切片内',
    'swagger_api_doc': 'nuclei openapi -> /openapi.json（实测 2026-11-19: -id 定向, errors=0, engine=1）',
    # 模式C（只追加不替代）：6 个精确 id，切片 http/exposures（实测 2026-11-20: -t http/exposures 递归加载 707 条）。
    # 模板档位普遍低于引擎（medium/low/info），故只背书不改档；.git/HEAD 全库无模板 ⇒ 永远只靠自研。
    'source_code_leak': 'nuclei git-config/exposed-svn/svn-wc-db/ds-store-file/exposed-gitignore/idea-folder-exposure（模式C 背书；切片 http/exposures 实测递归 707 条）',
    # 模式C 背书（2026-11-20）：ssl/ 38 个模板只有 low(6)/info(32)，CVE 线两条过滤全灭、
    # 面板线显式目录不含 ssl ⇒ 新增第三条 TLS 索引线（https 门控，slices=("ssl","severity:low")）。
    'tls_security': 'nuclei ssl: expired-ssl/self-signed-ssl/untrusted-root/mismatched/revoked/weak-cipher-suites（模式C 背书，模板 low 不降引擎 High；2026-11-23：TLS 线 exclude_severity 漏传已修——info 档模板（mismatched 等 32 个）与 shiro-detect/oob-param 此前被 -exclude-severity info 运行时排除；背书表死键 tls_cert_mismatch 已改名 tls_cert_hostname_mismatch 与引擎产出 type 对齐；tls-version/deprecated-tls 只有 extractor 无 matcher）',
    # shiro-detect 与引擎同通道（rememberMe ⇒ deleteMe），severity=info（http/technologies/），info 由 TLS 索引线放行；
    # matcher=word header "rememberMe=deleteMe"（模板 :24-26）⇒ 与引擎同一通道同一事实（发 rememberMe Cookie ⇒ 看 deleteMe 回应）；
    # 模板 info 不降引擎 Medium。CVE-2016-4437 刻意不接：要 interactsh DNS 回连 + 默认密钥，不接 OAST 永不命中。
    'shiro_rememberme': 'nuclei shiro-detect（模式C 背书；http/technologies/shiro-detect.yaml severity=info，由 TLS 索引线放行——2026-11-23 修复 exclude_severity 漏传前该模板实际被运行时排除，修复后切片才真满足；matcher=word header "rememberMe=deleteMe" 与引擎同通道同一事实；模板 info 不降引擎 Medium；CVE-2016-4437 不接——interactsh+默认密钥，永不命中=假覆盖）',
    # oob-param 与引擎 OOB 盲打同类事实（参数外带回连），severity=info ⇒ 由 TLS 索引线放行；
    # 只背书 OOB 类 finding，端口差分/带内/云元数据通道不背书（不是同一事实）
    'ssrf': '（2026-11-22 批次10 核对：模式C 背书在本机恒不命中，不作背书）nuclei oob-param-based-interaction / oob-header-based-interaction / request-based-interaction / xmlrpc-pingback-ssrf 判据全为 interactsh（http/vulnerabilities/generic/ severity=info，由 TLS 索引线放行）；本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加 -no-interactsh ⇒ 加载但恒不命中=假覆盖；xmlrpc-pingback 是 WP 专用另一件事；引擎 OOB 实判走自研本机 selfhost 回环（core/oob_channel.py）',
    # 2026-11-22 partial 批次2（实文核对）
    'cors': 'nuclei cors-misconfig（已接线（模式C，2026-11-23）；http/vulnerabilities/generic/cors-misconfig.yaml severity=info，TLS 索引线 + 低档文件线（2026-11-23 加线）放行；matcher=ACAO 回显攻击 Origin AND ACAC:true；只给「CORS Origin 反射」且 acac=true 的行补出处（origin 级，scope same-origin），通配/白名单/null/方法/头/Max-Age 语义仍自研）',
    'oauth': 'nuclei oauth-authorization-server-exposure（已接线（模式C，2026-11-23）；http/miscellaneous/oauth-authorization-server-exposure.yaml severity=info，TLS 索引线 + 低档文件线整目录放行；matcher=GET /.well-known/oauth-authorization-server ⇒ body 含 issuer+authorization_endpoint 且 200；只给「OAuth 端点发现」行补出处——模板探 RFC 8414 元数据端点、引擎探 authorize/token ⇒ 路径不同，按同主机 OAuth 暴露面 origin 级对齐（scope same-origin，同 graphql graphiql-exposure 先例）；redirect_uri 绕过/scope/client_id 授权流行无同事实模板不背书；ssrf-via-oauth-misconfig（medium）两条线滤掉 medium 刻意不接）',
    # 2026-11-22 批次9 重核：dast/vulnerabilities/crlf/crlf-injection.yaml 需 -dast ⇒ 生产链恒不执行；
    # 改用同 matcher（Set-Cookie 响应头注入，逐字相同）的通用模板，已加入 TLS 索引线与低档文件线。
    'crlf': 'nuclei crlf-injection-generic（已接线（模式C，2026-11-23）；http/vulnerabilities/generic/crlf-injection-generic.yaml severity=low，由 TLS 索引线/低档文件线（severity=low,info）放行；matcher 与 dast 版逐字相同（Set-Cookie 响应头注入，8 探针含 %E5%98%8D unicode 变体）；给「CRLF注入-响应拆分/编码绕过」行补出处——引擎行事实=新响应头出现（_header_injection_hit）与模板同一汇点，payload token 不同 ⇒ 按「同 origin+同汇点通道」对齐（scope same-origin）；模板 low 不降引擎 Critical/High；body 弱回显/日志伪造引擎不产出；⚠ dast/vulnerabilities/crlf/ 那条需 -dast ⇒ 恒不执行，不背书）',
    # 2026-11-22 批次11 核对（实文）：清单/源码暴露族 git-config / exposed-svn / svn-wc-db（medium）/
    # exposed-gitignore / idea-folder-exposure（info）/ ds-store-file（low），均在 http/exposures/configs
    # 与 http/exposures/files ⇒ 暴露面板线放行 ⇒ 模式C；.env 另由 generic-env（generic/ high，CVE 线
    # 放行，批次7 模式A）覆盖 ⇒ 实测 .env 确有模板；⚠ .aws/.ssh/.bash_history 无模板 ⇒ 覆盖面窄于引擎。
    'info_leak': 'nuclei git-config / exposed-svn / svn-wc-db（medium）/ exposed-gitignore / idea-folder-exposure（info）/ ds-store-file（low），均在 http/exposures/configs 与 http/exposures/files ⇒ 暴露面板线放行 ⇒ 模式C（2026-11-22 批次11 核对）；.env 另由 generic-env（generic/ severity=high，CVE 线放行，模式A）覆盖 ⇒ 实测 .env 有模板；⚠ .aws/.ssh/.bash_history 无模板 ⇒ 覆盖面窄于引擎；另 express-stack-trace + dont-panic-traceback（misconfiguration/ 通用 traceback，面板线放行）+ flask-debug-toolbar/django-debug-exposure/struts-debug-mode 等框架 debug 模板（只追加；不得按 "debug" 子串批量接 id）；2026-11-23 追加接线：security-txt/robots-txt/robots-txt-endpoint/sitemap-detect/dir-listing/directory-listing/email-extractor 七模板（http/miscellaneous/ 整目录双线放行）——信息文件行 path 级精确对齐背书（security.txt 行为本日新增事实行），目录列表行限根路径，email 行同 URL 同命题',
    # 2026-11-22 批次7 追加：generic-env（generic/ high）与引擎 .env 凭据线同事实（模式A）；
    # htpasswd-detection（configs/ high）补 .htpasswd 哈希判据通道（模式C，引擎只有 200+len 探测）。
    'info_leak_xxe_env': 'nuclei generic-env（模式A .env 凭据）+ htpasswd-detection（模式C .htpasswd 哈希）',
    # 2026-11-22 批次8（实文核对）：http-trace 与引擎 OPTIONS→Allow→TRACE 同一判据；info 不降 Medium。
    # ⚠ http/miscellaneous/http-trace.yaml 已加入低档文件线 template_dirs（批次8 落地）。
    # 2026-11-22 批次11 重核：低档文件线（severity low,info）显式列入 http/miscellaneous/http-trace.yaml
    # 与 http/miscellaneous 整目录 ⇒ 可放行；⚠ 模板只判 TRACE，不判 PUT/DELETE ⇒ 覆盖面窄于引擎。
    'verb_tampering': 'nuclei http-trace（已接线（模式C，2026-11-22）；http/miscellaneous/http-trace.yaml severity=info；matcher=①TRACE 响应体含 "TRACE / HTTP" ②OPTIONS 的 Allow 头含 TRACE ⇒ 与引擎 OPTIONS→Allow→TRACE 同一事实同一通道；info 不降引擎 Medium；只给「TRACE 开启」行补 judged_by/template_id/tool_severity/tool_endorsement_scope（same-origin），不改 severity/type/confidence、不新增条目、不闭嘴；⚠ 只判 TRACE，不判 PUT/DELETE ⇒ 覆盖面窄于引擎，其余支仍自研；options-method 只有 extractor 无 matcher，不接）',
    # 2026-11-22 批次8（实文核对）：路径归一化一支与两模板同事实（403→200 业务内容）⇒ 模式C；
    # 放行线=暴露面板线含 http/misconfiguration（severity 含 low/info、exclude_severity=""）。
    'parsing_shadow': 'nuclei nginx-status-403-bypass（模式C；http/misconfiguration/nginx/ severity=low）+ apache-tomcat-manager-path-normalization（模式C；http/misconfiguration/apache/ severity=info）；只背书路径变体绕过拒绝这一支，鉴权布尔参数/HPP 分支仍自研',
    'subdomain_takeover': 'nuclei http/takeovers 73 条（github-takeover 等 72×high；godaddy=medium、uptimerobot=low 由 TLS 线 low,info 放行——盲点已补；2026-11-22 随机抽 12 条复核：全部 dsl 双条件 + Host!=ip，结构一致；泛解析差分仍由引擎兜底）',
    # websocket_security（CSWSH）与 clickjacking（缺头≠无效头）：库内无同事实模板，NOT——不写行
    'nacos_exposure': 'nuclei nacos-authentication-bypass -> /nacos/v1/auth/users（实测 2026-11-19: -id 定向, errors=0, requests=3, hit=1；仅用户列表通道，配置通道仍自研）',
    'container_platform_exposure': 'nuclei docker-registry -> /v2/_catalog（实测 2026-11-19: -id 定向, errors=0, requests=1, hit=1；仅目录枚举通道，k8s /version 通道仍自研）',
    # ===== 2026-11-22 批次9 实文核对（12 引擎 + dast 前提复核）=====
    # 写这一批的目的：把"库里到底有没有同事实模板"固化成文字，防止下次按 id 子串乱接。
    # NOT 也写行（先例：spring_actuator 的假覆盖记录）——留白才会被误当成"还没查"。
    'lfi': 'nuclei generic-linux-lfi + generic-windows-lfi + generic-j2ee-lfi（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=high，CVE 线加载 http/ 全部二级目录 ⇒ 可放行；matcher 为规范文件内容回显 root:x:0:0/win.ini/web.xml，与引擎 FILE_INCLUDE_INDICATORS 强证据线同事实；high 不降引擎 High；.env/Base64/目录列表/php://filter 通道仍自研；⚠ dast/vulnerabilities/lfi/ 三条需 -dast ⇒ 恒不执行，不背书）',
    'rfi': '（2026-11-22 批次9 核对，NOT）库内唯一通用 RFI 模板 generic-rfi 在 dast/vulnerabilities/rfi/（需 -dast ⇒ 恒不执行），且 payload 指向外部 rfi.nessus.org ⇒ 恒不命中；http/ 下其余 rfi 命中均为产品固定端点 ⇒ 引擎 getaddrinfo 弱证据线纯自研',
    'ssti': 'nuclei twig-php-ssti（已接线（模式C，2026-11-22）；http/vulnerabilities/other/ severity=high，CVE 线加载 http/ 全部二级目录 ⇒ 可放行；matcher 为算术带内回显 {{1337*1338}}→1788906 且 status≠404，与引擎 L1 同一事实；仅 Twig + 固定参数 search_key 一支，引擎覆盖 16 种模板引擎 ⇒ 其余通道仍自研；⚠ dast/vulnerabilities/ssti/ 实为 24 个文件需 -dast ⇒ 恒不执行，不背书）',
    'ssi_injection': '（2026-11-22 批次9 核对，NOT）全库 0 条 server-side include 模板 ⇒ SSI 注入判定纯自研',
    'el_injection': '（2026-11-22 批次9 核对，NOT）仅 expressionengine-detect（technologies/）与 expression-engine-exception（exposures/logs/ 错误页 info）⇒ 均非注入判定，EL 注入纯自研',
    'dotnet_deserialization': '（2026-11-22 批次9 核对，NOT）库内 .NET 反序列化命中全为 CVE 专用（http/cves/2026/CVE-2026-58644、2025/CVE-2025-{49533,53770,53771}、2021/CVE-2021-{26295,35464}），cves 目录默认不加载 ⇒ .NET 反序列化通用判定纯自研',
    'fastjson_deserialization': '（2026-11-22 批次9 核对，假覆盖不背书）fastjson-1-2-{24,41,42,43,47,62,67,68}-rce 在 http/vulnerabilities/fastjson/ severity=critical（CVE 线可加载），但判据纯 interactsh DNS 回连；本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加 -no-interactsh ⇒ 8 条恒不命中=假覆盖，不作背书；引擎 autoType 载荷回显指纹纯自研；另 http/vulnerabilities/hikvision/hikvision-fastjson-rce、http/vulnerabilities/other/vlife-fastjson-rce、http/vulnerabilities/seeyon/seeyon-oa-fastjson-rce 3 条产品线模板同为 interactsh 判据 ⇒ 同恒不命中；库内无带内 fastjson RCE 判据模板（http/technologies/fastjson-version.yaml 仅版本指纹）',
    'struts2_ognl': '（2026-11-22 批次9 核对，NOT）struts-ognl-console.yaml severity=unknown ⇒ 任何 -severity 白名单都不可达；真模板 CVE-2017-5638 / CVE-2018-11776 在 http/cves/ 而 cves 目录默认不加载 ⇒ Struts2 OGNL 判定纯自研',
    'spring4shell': 'nuclei CVE-2022-22965（2026-11-22 批次9 核对；http/cves/2022/ severity=critical，需定向 -id 行放行 http/cves/2022/CVE-2022-22965.yaml；matcher 为 interactsh OAST 回连，与引擎「class.module 参数引起 Spring 绑定异常」报错指纹不同事实 ⇒ 只能模式C；且本机 -no-interactsh ⇒ 恒不命中；库内另有 dast/cves/2022/CVE-2022-22965.yaml 变体但 dast 需 -dast ⇒ 生产链不执行 ⇒ 双重失效；库内无非 OAST 的 spring4shell 判据模板）',
    'spring_cloud_gateway': 'nuclei springboot-gateway（已接线（模式C，2026-11-22）；http/misconfiguration/springboot/ severity=medium，暴露面板线含 http/misconfiguration ⇒ 放行；matcher 要求响应头 application/json 且只探 2 条路径，引擎探 3 条路径 ⇒ 模板结论不是引擎结论的超集 ⇒ 只追加不替代：同一路径命中才给引擎行补 judged_by/template_id/tool_severity，不改 severity/type/confidence、不新增条目、不闭嘴）',
    'view_state': '（2026-11-22 批次9 核对，NOT）全库 0 条 ViewState MAC 校验模板（enablemacvalidation / mac validation 均 0 命中）⇒ ViewState 反序列化判定纯自研',
    'backend_component_cve': '（2026-11-22 批次9 核对，NOT）全库 0 条版本区间模板（version_lt / version_gte 均 0 命中）⇒ 后端组件版本判定纯自研',
    'dependency_manifest': '已接线（模式C，2026-11-22）：只给「依赖清单泄露（依赖审计：信息暴露）」行补工具出处，危险依赖版本行不背书（模板判不了版本区间）；清单暴露模板 25 个，25/25 均在暴露面板线切片覆盖范围内（面板线切片含 http/exposures 与 http/misconfiguration，severity 覆盖 critical,high,medium,low,info 且 exclude_severity 为空）：http/exposures/configs 8 个 — package-json,composer-config,pipfile-config,pyproject-toml,python-setup-config,maven-settings-xml-exposure,nuget-config-exposure,symfony-lock-exposure；http/exposures/files 16 个 — yarn-lock,yarn-integrity-disclosure,pnpm-lock,bun-lock,npm-shrinkwrap-exposure,python-requirements-disclosure,pipfile-lock,pyproject-disclosure,go-mod-disclosure,github-gemfile-files,cargo-toml-file,cargo-lock-package,bower-json,gradle-libs,nuget-package-config,pear-registry-exposed；http/misconfiguration 1 个 — typo3-composer；缺口：pom.xml、go.sum、poetry.lock、uv.lock、flake.lock、mix.lock、ivy.xml、*.csproj、build.gradle、environment.yml 等清单无模板 ⇒ 版本/危险依赖判定纯自研',
    'open_redirect': 'nuclei open-redirect-generic（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=medium，medium 档定向 nuclei 线（_med_slices 含 http/vulnerabilities）已真加载 ⇒ 不再是假覆盖；matcher 只看本目标响应的 Location 头含 oast.me 字面量 ⇒ 无外部回连依赖；模板事实=根路径族 GET /<payload> ⇒ 3xx 且 Location 含 oast.me，引擎事实=recon 端点+真实参数 ⇒ Location 含外部域名 ⇒ payload 域不同，不能按端点/参数名比对，只按「同一主机+同一通道（Location 头）」对齐；只给 Location 通道行补 judged_by/template_id/tool_severity/tool_endorsement_scope，不改 severity/type/confidence、不新增条目、不闭嘴；Meta/JS/JSON 回显与 Low 疑似行不背书；⚠ dast/vulnerabilities/redirect/ 两条需 -dast ⇒ 恒不执行，不背书）',

    'host_header': 'nuclei host-header-injection（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=info，TLS/低档线放行；matcher=GET BaseURL 带 Host: {{randstr}}.tld ⇒ 响应体回显注入主机名且 200，与引擎 _test_host_reflection 的 Host 头探针同事实同通道 ⇒ 同源对齐，范围 same-origin；只给「Host 头反射」行补 judged_by/template_id/tool_severity/tool_endorsement_scope，不改 severity/type/confidence、不新增条目、不闭嘴；重定向劫持/vhost/密码重置/缓存投毒提示行不背书）',
    'cache_poison': 'nuclei cache-poisoning（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=low，TLS/低档线放行；matcher=两阶段回放：带注入头（X-Forwarded-Host 等）请求后第二次无注入头请求的响应仍含注入值 ⇒ 与引擎 _test_cache_poisoning 头反射线同一回放同一事实 ⇒ 同源对齐，范围 same-origin；只给「缓存投毒-头反射」行补出处，不改档位、不闭嘴；响应差异(Info)/Cache-Control 静态线/缓存欺骗/键污染行不背书；cache-poisoning-xss 与 nextjs/wordpress 产品变体不接）',

    # ===== 2026-11-22 批次11 实文核对（22 引擎：权威库 C:/Users/39624/nuclei-templates 逐条实读）=====
    # 口径同 docs/ENGINE_TOOL_JUDGE_POLICY.md §4.7（同一事实 + 结论方向）；生产可达性按 src/vulnclaw
    # 生产链的 5 条 nuclei 线（CVE 线 critical,high / 暴露面板线 / medium 定向线 / TLS 索引线 / 低档文件线）
    # 判定；dast/ 需 -dast、headless/ 需 -headless、javascript·file·code·cloud 协议目录不在 _want
    # ⇒ 这些目录的模板恒不执行（=假覆盖）；http/cves 默认不加载。NOT 也写行（留白会被误当成还没查）。
    # --- 模式C（同一事实，模板只覆盖一支）---
    'cmdi': 'nuclei header-command-injection（已接线（模式C，2026-11-23，有限接线）；http/fuzzing/ severity=critical，CVE 线 critical,high 放行；matcher=请求头注入 ⇒ 响应体含 uid=/gid=/groups= 或 root:.*:0:0，与引擎 _CMD_EXEC_SIGNS 汇点 token 完全重叠 ⇒ 只给「命令注入-CMD执行」且 evidence 含 uid=/gid=/root:x:0:0 的行补出处，scope=cross-vector-same-sink（模板通道=请求头，引擎通道=query 参数，向量不同）；时间盲注/疑似行不背书；⚠ unix-command-injection 在 dast/vulnerabilities/injection/ 需 -dast ⇒ 恒不执行，不背书；参数/延时/OOB 通道仍自研）',
    'xss': '已接线（模式C，2026-11-23）：top-xss-params（http/vulnerabilities/generic/ severity=high，CVE 线放行；38 参数 × svg/onload 载荷回显）背书「XSS-反射型」行 + xss-fuzz（同目录 severity=medium，medium 定向线放行）背书「XSS-JS执行」行 + xss-uri-reflected（同目录 severity=low，2026-11-23 收尾加线：TLS/低档白名单显式加载该文件）背书「XSS-疑似」行；同源+端点级路径相等门（模板一次塞 38/60 个参数 ⇒ 参数级不可行；payload token 门控不可行 ⇒ 用引擎自证行门控）；DOM 行不背书；存储/表单跟踪支仍自研（dalfox 只作第二意见）',
    'xxe': '（2026-11-22 批次11 核对，假覆盖不背书/结论 NOT）nuclei generic-blind-xxe（http/vulnerabilities/generic/ severity=high，CVE 线可加载 ⇒ 模式C 通道）但判据纯 interactsh 回连；本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加 -no-interactsh ⇒ 加载但恒不命中=假覆盖 ⇒ 不作背书；⚠ generic-xxe 在 dast/vulnerabilities/xxe/ 需 -dast ⇒ 恒不执行；带内回显线库内无模板 ⇒ 引擎 OOB 实判走自研本机 selfhost 回环',
    'graphql': '已接线（模式C，2026-11-23）：graphql-alias-batching / graphql-array-batching / graphql-field-suggestion（info）+ graphiql-exposure / graphql-voyager / apollo-sandbox-ui-exposed（low）六条，http/misconfiguration/ 面板线放行；origin 级对齐（模板恒打 /graphql、/api/graphql 固定路径，引擎端点是真实发现端点）；只给「别名碰撞攻击 / 请求级批量 / 字段建议泄漏 / 端点发现」行补出处；内省开启/递归查询/敏感字段/IDOR 无同事实模板 ⇒ 不背书；graphql-playground severity=unknown ⇒ 不可达不接；get-method / directive-overloading 无对应引擎 finding ⇒ 不接；无 introspection 模板、无注入测试 ⇒ 覆盖面窄于引擎',
    'jwt': 'nuclei genieacs-default-jwt（2026-11-22 批次11 核对；http/misconfiguration/ severity=high，CVE 线 + 暴露面板线放行；matcher=body 含 "provision":/"provisionArgs": 与 JWT Secret 提示 ⇒ 固定默认密钥同一事实 ⇒ 模式C）；⚠ 通用弱密钥/alg:none/KID/JKU 模板只在 http/cves ⇒ 默认不加载；jwt-token（http/exposures/tokens/generic/ severity=unknown 且无 matcher）⇒ 任何白名单不可达 ⇒ 两条都不背书；JWT 攻击判定主体仍自研',
    'auth_enumeration': 'nuclei gitlab-api-user-enum（medium）/ gitlab-user-enum（info）/ gitea-userenum（low）/ drupal-user-enum-ajax（info），均在 http/misconfiguration/ ⇒ 暴露面板线放行 ⇒ 模式C；⚠ 只覆盖单产品 API/后台枚举，通用登录表单响应差分与时序差分无模板 ⇒ 覆盖面窄于引擎',
    'file_upload': 'nuclei exposed-jquery-file-upload（http/misconfiguration/ severity=critical，CVE 线放行；GET /jquery-file-upload/server/php/ ⇒ body 以 {"files": 开头）+ exposed-file-upload-form（http/miscellaneous/ severity=info，低档文件线放行；页面含 type="file" 且 id="file"）⇒ 模式C；⚠ 只判「暴露表单/端点」，不测文件类型与内容校验 ⇒ 覆盖面窄于引擎',
    'deserialization': 'nuclei smartbi-deserialization（2026-11-22 批次11 核对；http/vulnerabilities/smartbi/ severity=high，CVE 线放行；matcher=body 含 "H~CxOm~" ⇒ 产品线同一事实 ⇒ 模式C）；⚠ shiro-deserialization-detection（severity=unknown）⇒ 任何白名单不可达；通用 CWE-502 模板全在 http/cves ⇒ 默认不加载 ⇒ 通用反序列化（pickle/O:/rO0AB）判定纯自研（ysoserial 只作载荷生成）',
    'cloud_container_exposure': 'nuclei unauth-etcd-server（2026-11-22 批次11 核对；http/misconfiguration/kubernetes/ severity=high，暴露面板线放行；GET /v2/keys/ ⇒ body 含 "node":/"key:" ⇒ 模式C，但只判 etcd 一面）；⚠ metadata-service-aws/azure/gcp（http/misconfiguration/proxy/ severity=critical）判「代理转发型元数据滥用」≠ 目标自身元数据 ⇒ 不背书；⚠ cloud/ 663 条不在生产链 _want ⇒ 恒不执行=假覆盖；活体元数据探测仍自研（trivy k8s 只做镜像配置审计）',
    'api_security': 'nuclei graphql-alias-batching / graphql-array-batching（http/misconfiguration/graphql/ severity=info，暴露面板线放行；alias 批处理要求 body 同时出现 6 个别名键 ⇒ 模式C）；⚠ 覆盖面窄于引擎（引擎 100 alias DoS 量级）；file-nginx-rate-limiting 在 file/ 协议目录 ⇒ 生产链 _want 不含 file ⇒ 恒不执行 ⇒ 不背书；库内无速率绕过/JWT 重放模板 ⇒ 限流与重放面仍自研（kiterunner 未在治目声明）',
    # --- 模式C（2026-11-23 接线；批次11 曾判模式A，作废——面板线实测 matched=0 会假阴性，
    # prometheus-exposed-panel 撞 /graph 事故 ⇒ 精确 id 收口）---
    'exposure_fingerprint': '已接线（模式C，2026-11-23）：7 个同事实模板按 origin+端点级路径相等收口背书 — nacos-auth-bypass(critical, http/vulnerabilities/other/)/nacos-authentication-bypass(critical, http/misconfiguration/)/nacos-info-leak(high, http/vulnerabilities/other/) 覆盖 Nacos 用户列表与配置中心面；solr-admin-query(high, http/misconfiguration/solr-query-dashboard.yaml)/solr-panel-exposure(info, http/exposed-panels/) 覆盖 Solr Admin 未授权面；prometheus-metrics(medium, http/exposures/configs/)/prometheus-log(low, http/misconfiguration/prometheus/) 覆盖 /metrics 与 /prometheus、/actuator/prometheus 面；NUCLEI_REQUIRED_SLICES=("http/exposed-panels","http/misconfiguration","http/exposures") 只写面板线实际登记的三切片（绝不混入 CVE 线 severity 切片，AND 子集判定缺席即整引擎退自研）；只补 judged_by/template_id/tool_severity/tool_endorsement_scope(same-endpoint)，不改档位、不新增条目、不闭嘴；⚠ 全库无 Confluence 内容读取/AppLinks 模板、无 Solr info/system 版本模板 ⇒ 这三个 type 如实纯自研；intrusive 模板 nacos-create-user（POST+DELETE 改状态）与 dast 模板不接',
    # --- NOT（无同事实模板；判定纯自研）---
    'ldap': '（2026-11-22 批次11 核对，NOT）库内 ldap 命中 14 条全是另一事实：http/cves 产品 CVE（LDAP 作 RCE 向量）+ LDAP 管理面板暴露（ldap-account-manager-panel / phpldapadmin-panel / unauth-ldap-account-manager）+ 域信息泄露（glpi-status-ldap-domain-disclosure）+ 产品 XSS（phpldapadmin-xss / ldap-wp-login-xss）⇒ 无 LDAP filter 注入模板 ⇒ LDAP 注入判定纯自研',
    'xpath_injection': '（2026-11-22 批次11 核对，NOT）全库 0 条 xpath 模板（此前命中的 2 条 cucm 是 XML API 枚举的 "xml" 子串误撞）⇒ XPath 注入判定纯自研',
    'web_cache_deception': '（2026-11-22 批次11 核对，NOT）全库 0 条 cache deception 模板；cache 类命中全是另一事实（http/fuzzing/cache-poisoning-fuzz、generic/cache-poisoning(+xss)、akamai/cdn 缓存投毒）⇒ 缓存欺骗判定纯自研',
    'prototype_pollution': '（2026-11-22 批次11 核对，NOT）唯一模板 prototype-pollution-check 在 headless/（severity=medium），nuclei 执行 headless 模板需 -headless，而生产链 args 从不传该开关 ⇒ 恒不执行=假覆盖 ⇒ 不背书 ⇒ 原型污染判定纯自研',
    'js_library_cve': '（2026-11-22 批次11 核对，NOT）js-libraries-detect 在 headless/technologies/（info，需 -headless ⇒ 生产链恒不执行=假覆盖，且只做版本指纹不做 CVE 映射）；JS 框架版本→CVE 映射模板全在 http/cves ⇒ 默认不加载；http/technologies/ 指纹模板多 info ⇒ 被 CVE 线 critical,high 滤掉 ⇒ 无版本→CVE 映射模板 ⇒ 版本→CVE 判定纯自研',
    'phishing_domain': '（2026-11-22 批次11 核对，NOT）http/osint/phishing/ 400 条（severity=info 399 + 1 条未写 severity，0 条 critical/high）且判「页面内容像某品牌」＝另一事实；http/osint 只在 CVE 线（critical,high）可达 ⇒ 该目录恒不可达 ⇒ 无同形字/typosquat 同事实模板 ⇒ 同形字域名枚举仍自研（dnstwist 未在治目声明）',
    'ad_enum': '（2026-11-22 批次11 核对，nuclei 侧不背书）nuclei ldap-anonymous-login-detect（javascript/misconfiguration/ldap/ severity=medium）/ ldap-metadata（javascript/enumeration/ldap/ severity=info）/ smb-enum / smb-enum-domains（javascript/enumeration/smb/ severity=info）全在 javascript/ 协议目录 ⇒ 生产链 _want 只有 http/ssl/dns/network ⇒ 恒不执行=假覆盖 ⇒ 不背书（且只做匿名登录+元数据，不做域用户枚举）；AD 枚举走 impacket / ldap3 / Certipy（后两者未在治目声明），AD CS ESC1-17 未覆盖',
    're_static': '（2026-11-22 批次11 核对，NOT）全库 0 条 PE/ELF/Mach-O/APK/DEX/YARA 静态分析模板 ⇒ nuclei 侧无同事实模板 ⇒ NOT；二进制/APK 静态判定纯自研（源码侧另走 SAST：semgrep / codeql，治目已声明 capability=sast）',
    'protocol_fuzz': '（2026-11-22 批次11 核对，NOT）http/fuzzing/ 12 条全是 HTTP 层 fuzz（header-command-injection / cache-poisoning-fuzz / linux-lfi-fuzzing / windows-lfi-fuzzing / prestashop-module-fuzz / waf-fuzz / mdb-database-file / ssrf-via-proxy / wordpress-* / xff-403-bypass），network/**/fuzz 实测 0 条 ⇒ 无协议层畸形报文模板 ⇒ NOT；ffuf 是目录爆破（capability=dir_brute）≠ 协议 fuzz ⇒ 协议层 fuzz 判定纯自研',

}


def engine_names() -> list:
    """从 engines/*.py 提取 name 属性（真实注册名）。"""
    return sorted(engine_file_map())


def engine_file_map() -> dict:
    """engine 注册名 -> 声明它的源文件（同名的多个只记第一个，并在 name 处留痕）。"""
    out = {}
    for f in sorted(ENGINES_DIR.glob('*.py')):
        if f.name == 'base.py':
            # base.py 是引擎基类集合（BaseEngine 等），不参与映射
            continue
        text = f.read_text(encoding='utf-8', errors='replace')
        # 2026-11-22：放宽支持 `name: str = "..."`（AnnAssign）——websocket_security
        # 用的就是这种写法，旧正则漏掉它 ⇒ 引擎从覆盖率表消失。
        for m in re.finditer(r'^\s{4}name(\s*:\s*str)?\s*=\s*["\']([a-z0-9_]+)["\']', text, re.M):
            out.setdefault(m.group(2), f)
    return out


#: 判定「真的在调工具」的调用标记。**只有出现这些**才算出题给工具，
#: 光在 docstring 里提到工具名不算（历史事故：注释写了 trivy，代码从未调用）。
_INVOKE_MARKERS = (
    'run_tool(',
    'get_tool_path(',
    'Adapter(',
    '_adapter',
    'run_nuclei_async',
    'tool_triage',
    'tool_judges',
    'tool_hit_index',
    # 2026-11-19：工具优先的两个**函数级**入口。原来只认 'tool_judges'（模块名），
    # 而通道级接线用的是 `exposure_findings(`/`tool_upgrades(`/`_tool_first(`，
    # 类体里没有模块名的那些引擎会被误报成「未接线」——
    # `container_platform_exposure` 就因此显示 ❌，而它其实已经把判定权交出去了。
    # 覆盖率表的价值全在「可信」二字上，漏标一条就等于表在骗人。
    'exposure_findings(',
    'tool_upgrades(',
    '_tool_first(',
    'ToolFirstExposureMixin',
    'mark_tool(',
)


def _engine_class_texts() -> dict:
    """engine 注册名 -> 该类自己的源码文本（到下一个 class 为止）。

    为什么要按类切片：2026-11-19 第一版按整个文件扫，logic_leak_engines_2.py 里
    一个引擎接了 nuclei，同文件另外 6 个引擎全被误判为"已接线"（实测 1 -> 8 的虚高）。
    按类切片后，只有真正在类内调用工具的那个引擎算接线。
    """
    out = {}
    for f in sorted(ENGINES_DIR.glob("*.py")):
        try:
            src = f.read_text(encoding='utf-8', errors='replace')
            tree = ast.parse(src, filename=str(f))
        except (OSError, SyntaxError):
            continue
        lines = src.splitlines()
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            eng = ''
            for item in node.body:
                if isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant) \
                        and isinstance(item.value.value, str):
                    for tgt in item.targets:
                        if getattr(tgt, 'id', '') == 'name':
                            eng = item.value.value
                elif isinstance(item, ast.AnnAssign) and isinstance(item.value, ast.Constant) \
                        and isinstance(item.value.value, str) \
                        and getattr(item.target, 'id', '') == 'name':
                    # 2026-11-22：支持 `name: str = "..."` 注解写法（websocket_security 同型）
                    eng = item.value.value
            if not eng:
                continue
            end = getattr(node, 'end_lineno', None) or node.lineno
            out.setdefault(eng, (f, "\n".join(lines[node.lineno - 1:end])))
    return out


def wired_engines(name_map: dict) -> dict:
    """实测 engine -> [已接线的工具名]（仅限 MAP 里写的主判据工具）。

    口径：该引擎类自己的源码里同时出现「调用标记」与「工具名」才计为已接线。
    这是负面可证伪的检测：它只能证明"有调用点"，不能证明"调用点覆盖了全部判定"；
    因此表格把它写成「实测接线」而不是「已替换完成」。
    """
    out = {}
    class_texts = _engine_class_texts()
    for eng, path in name_map.items():
        _level, tool, _note = MAP.get(eng, ('none', '', ''))
        if not tool:
            out[eng] = []
            continue
        _path, src = class_texts.get(eng, (path, ''))
        if not src:
            try:
                src = path.read_text(encoding='utf-8', errors='replace')
            except OSError:
                out[eng] = []
                continue
        low = src.lower()
        has_marker = any(mk.lower() in low for mk in _INVOKE_MARKERS)
        found = []
        for cand in re.split(r'\s*/\s*|\s*\+\s*', tool):
            cand = cand.strip()
            if not cand:
                continue
            base = cand.split('（')[0].strip()  # 去掉「（未声明）」这类注解
            if base and base.lower() in low and has_marker:
                found.append(base)
        out[eng] = found
    return out


def declared_capabilities() -> dict:
    """读工具治目里的 tool -> capability（不解析完整 YAML，只要这一层）。"""
    out, cur = {}, None
    for line in TOOL_DIR.read_text(encoding='utf-8', errors='replace').splitlines():
        m = re.match(r'^  ([a-zA-Z0-9_.-]+):\s*$', line)
        if m:
            cur = m.group(1)
            continue
        m = re.match(r'^    capability:\s*([a-z_]+)', line)
        if m and cur:
            out[cur] = m.group(1)
    return out


def template_counts(nuclei_dir: Path) -> dict:
    if not nuclei_dir or not Path(nuclei_dir).exists():
        return {}
    out = {}
    for sub in ('http/takeovers', 'http/misconfiguration', 'http/exposed-panels',
                'http/default-logins', 'http/exposures', 'http/cves',
                'http/technologies', 'cloud/kubernetes', 'network', 'ssl'):
        p = Path(nuclei_dir) / sub
        out[sub] = len(list(p.rglob('*.yaml'))) if p.exists() else 0
    out['total'] = len(list(Path(nuclei_dir).rglob('*.yaml')))
    return out


def render(names, caps, tmpl, wired=None) -> str:
    wired = wired or {}
    rows, counts = [], {k: 0 for k in LEVELS}
    for n in names:
        level, tool, note = MAP.get(n, ('none', '', '未登记映射（默认按无现成实现处理，请补 MAP）'))
        counts[level] = counts.get(level, 0) + 1
        rows.append((n, level, tool, note))
    # 「声称该用工具」与「真在调工具」是两件事：前者靠 MAP（人写），后者靠源码实测。
    # 只统计声称有工具的引擎里有多少真接线 —— 这才是「工具作主判据」的完成度。
    claimed = [n for n, level, tool, _ in rows if tool]
    wired_yes = [n for n in claimed if wired.get(n)]
    near_full_claimed = [n for n, level, tool, _ in rows if level == 'full' and tool]
    near_full_wired = [n for n in near_full_claimed if wired.get(n)]
    rows.sort(key=lambda r: (LEVELS.index(r[1]), r[0]))
    total = len(rows) or 1
    lines = [
        '# 引擎 x 现成工具 覆盖率对照表',
        '',
        '> 由 `scripts/engine_tool_coverage.py` 生成，**不要手改**。改口径请改脚本里的 MAP。',
        '',
        '## 结论（先说数）',
        '',
        '| 档位 | 含义 | 引擎数 | 占比 |',
        '| --- | --- | --- | --- |',
    ]
    for k in LEVELS:
        lines.append('| %s | %s | %d | %.0f%% |' % (k, LEVEL_LABEL[k], counts[k], 100.0 * counts[k] / total))
    lines += ['', '引擎总数：**%d**（来自 engines/*.py 的 name 属性）。' % len(rows), '']
    lines += [
        '## 实测接线（源码级，可证伪）',
        '',
        '| 口径 | 数量 | 占比 |',
        '| --- | --- | --- |',
        '| 声称该用工具的引擎（MAP 里有工具名） | %d | — |' % len(claimed),
        '| 其中**源码里真有调用点**的 | %d | %.0f%% |' % (
            len(wired_yes), 100.0 * len(wired_yes) / (len(claimed) or 1)),
        '| 声称 full（工具能给结论）的引擎 | %d | — |' % len(near_full_claimed),
        '| 其中**真接线**的 | %d | %.0f%% |' % (
            len(near_full_wired), 100.0 * len(near_full_wired) / (len(near_full_claimed) or 1)),
        '',
        '> 判定口径：引擎源文件里同时出现**调用标记**（run_tool / get_tool_path / Adapter / '
        'run_nuclei_async / tool_triage / mark_tool）与**工具名**，才计为已接线；只能证明「有调用点」，'
        '不能证明「调用点覆盖了全部判定」，所以叫实测接线，不叫替换完成。',
        '',
    ]
    if tmpl:
        lines += [
            '## 本地可用的 nuclei 模板存量（离线实测）',
            '',
            '| 模板类别 | 条数 |',
            '| --- | --- |',
        ]
        for k in ('http/cves', 'http/exposed-panels', 'http/misconfiguration',
                  'http/default-logins', 'http/exposures', 'http/technologies',
                  'http/takeovers', 'cloud/kubernetes', 'network', 'ssl', 'total'):
            if k in tmpl:
                lines.append('| %s | %d |' % (k, tmpl[k]))
        lines.append('')
    lines += [
        '## 工具治目里已声明的能力（可直接调用）',
        '',
        '| 工具 | capability |',
        '| --- | --- |',
    ]
    for tool, cap in sorted(caps.items()):
        lines.append('| %s | %s |' % (tool, cap))
    lines += [
        '', '## 逐引擎对照',
        '',
        '| 引擎 | 档位 | 主判据工具 | 实测接线 | 模板核对 | 说明 |',
        '| --- | --- | --- | --- | --- | --- |',
    ]
    for n, level, tool, note in rows:
        hit = wired.get(n) or []
        mark = ('✅ ' + ', '.join(hit)) if hit else ('❌ 未接线' if tool else '—')
        ver = VERIFIED_TEMPLATE.get(n, '—')
        lines.append('| %s | %s | %s | %s | %s | %s |'
                     % (n, level, tool or '—', mark, ver, note))
    lines += [
        '',
        '## 怎么用这张表',
        '',
        '1. `full` 的引擎：把判定改为「调工具 + 归一化」，自研判据降为兜底，并在 finding 上标 `judged_by`。',
        '2. `partial` 的引擎：先接工具拿到它擅长的部分，自研只补工具给不出的（表里已写缺哪块）。',
        '3. `none` 的引擎：这些是护城河（业务逻辑/编排/证据链），不要为了「统一架构」硬接工具。',
        '4. `ungated`/需凭据的：只在有授权凭据时跑，报告里必须标「未覆盖」而不是「没问题」。',
        '5. **判定权与出处的完整口径见 [ENGINE_TOOL_JUDGE_POLICY.md](../ENGINE_TOOL_JUDGE_POLICY.md)**：',
        '   三条口径、接工具三问（含三次撞车案例）、degraded 阈值、出处四层、守卫清单。',
        '   本表只回答「数字是多少」，那份文档回答「为什么这样接」。',
        '',
    ]
    return '\n'.join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description='引擎 x 现成工具覆盖率对照表')
    ap.add_argument('--out', default=str(DEFAULT_OUT))
    ap.add_argument('--nuclei-dir', default=os.path.expanduser('~/nuclei-templates'))
    ap.add_argument('--json-out', default='')
    args = ap.parse_args(argv)
    name_map = engine_file_map()
    names = sorted(name_map)
    caps = declared_capabilities()
    tmpl = template_counts(Path(args.nuclei_dir))
    wired = wired_engines(name_map)
    md = render(names, caps, tmpl, wired)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding='utf-8')
    if args.json_out:
        payload = {'engines': len(names), 'templates': tmpl,
                   'declared_tools': len(caps),
                   'levels': {n: MAP.get(n, ('none',))[0] for n in names},
                   'wired': {n: wired.get(n) or [] for n in names if wired.get(n)},
                   'verified_template': dict(VERIFIED_TEMPLATE)}
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    counts = {}
    for n in names:
        lv = MAP.get(n, ('none',))[0]
        counts[lv] = counts.get(lv, 0) + 1
    print('ENGINES=%d TOOLS=%d TEMPLATES=%d' % (len(names), len(caps), tmpl.get('total', 0)))
    print('LEVELS=' + json.dumps(counts, ensure_ascii=False))
    print('WRITTEN=' + str(out))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())