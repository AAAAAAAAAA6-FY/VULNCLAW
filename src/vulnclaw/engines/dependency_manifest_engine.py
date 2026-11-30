# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/dependency_manifest_engine.py
"""
依赖清单深度解析引擎（DependencyManifestEngine，2026-10-19）

背景：本机靶场 GT 对账（scripts/local_lab.py）中 18+ 个依赖清单端点
（/package.json /package-lock.json /yarn.lock /pom.xml /spring-pom.xml
/fastjson-pom.xml /gradle.lockfile /composer.json /composer.lock
/Gemfile.lock /go.mod /requirements*.txt /poetry.lock /Pipfile.lock
/deps.json /deps-npm-extra.json /jackson-pom.xml /struts-pom.xml …）
此前只落进 InfoLeakEngine 的敏感路径 Info 级 finding，缺类型判定与版本级分析。

本引擎做两级判定（fail-closed：解析失败只报基线，不产版本级证据）：
  1) 基线：清单文件本身暴露 → Medium，type 含「依赖审计」关键字
     （GT 对账 expect=["依赖审计"] 双向子串匹配，detect_regression._match_type），
     evidence 带文件名与包数（截断展示前 10 个）；
  2) 升级：命中危险包特征表 → High/Critical（log4j、fastjson、
     commons-collections 反序列化族 = Critical），evidence 带 包==版本 行，
     finding dict 附 packages=[{name, version}] 供下游 CVE 索引比对
     （ai/orchestration/phases/phases_taskgen._gen_cve_task 读
     thirdparty/nuclei-templates/cve_index —— 本引擎只备好结构化数据，
     不重复其职责）。
"""
import json
import os
import re
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine

_NL = chr(10)

# ==========================================================================
# osv-scanner 外包通道（2026-11-25，任务②：版本级判定外包 + fail-closed 回退）
#
# 口径：
#   · 二进制在（thirdparty/osv-scanner/osv-scanner.exe，治目 tool_directory.yaml 声明
#     ver=2.7.1，sha256 与上游 SHA256SUMS 逐字一致）且清单格式是 osv-scanner 认识的
#     **锁文件**（精确版本）⇒ 落盘临时 lockfile（tempfile.tempdir 已被 settings 钉到
#     _runtime_cache/tmp）→ osv-scanner scan source --lockfile=<f> --format json →
#     解析 OSV 影响区间 ⇒ 版本级 finding（判定源 osv-scanner，经 run_tool 治理网）；
#   · osv-scanner 语义：rc=0 无命中 / rc=1 有命中 —— rc=1 是「扫出漏洞」不是工具失败
#     （ok_returncodes [0,1] 已在 thirdparty/tools.yaml 声明，EHole 同型）；
#   · 缺二进制 / 非锁文件格式 / 扫描失败（超时、rc 非 0/1、JSON 坏、任何异常）⇒
#     **fail-closed 回退自研 DANGEROUS_PACKAGES 路径**；基线「信息暴露」finding 无论
#     何时都由引擎自有通道产出，不外包。
# ==========================================================================

#: osv-scanner 认识的锁文件格式（引擎 _FORMAT_BY_BASENAME 的子集）。范围型清单
#: （package.json/composer.json/Pipfile/deps.json/packages_config 的版本是区间，
#: osv-scanner 锁文件解析器不收）⇒ 保持自研表判定。
OSV_LOCKFILE_FORMATS = frozenset({
    "npm_lock", "yarn_lock", "maven", "requirements", "poetry_lock",
    "pipfile_lock", "gemfile_lock", "go_mod", "composer_lock", "gradle_lock",
})

#: OSV database_specific.severity（GHSA 口径）→ 报告层档位映射
_OSV_SEV_MAP = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MODERATE": "Medium",
    "MEDIUM": "Medium",
    "LOW": "Low",
}


def _cvss_score_to_sev(score: str) -> str:
    """数值 CVSS（osv-scanner groups[].max_severity）→ 报告层档位（解析失败返回空串）。"""
    try:
        s = float(str(score).strip())
    except (TypeError, ValueError):
        return ""
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    if s > 0:
        return "Low"
    return ""


def _score_gt(a: str, b: str) -> bool:
    """CVSS 数值比较（解析失败按 0 处理，不抛异常）。"""
    try:
        return float(str(a).strip()) > float(str(b).strip())
    except (TypeError, ValueError):
        return False

_OSV_TIMEOUT_S = 120  # 单次 osv-scanner 调用上限（含 api.osv.dev 批量查询）


def _v3(version: str) -> Tuple[int, int, int]:
    """版本号解析为 3 元组（解析失败的段按 0 处理，不抛异常）。"""
    try:
        parts = re.split(r"[.+-]", str(version).strip())
        nums = []
        for p in parts[:3]:
            m = re.match(r"\d+", p)
            nums.append(int(m.group(0)) if m else 0)
        while len(nums) < 3:
            nums.append(0)
        return (nums[0], nums[1], nums[2])
    except Exception:  # noqa: BLE001 - suppression kept during the English-only comment cleanup; the original reason is archived in the cleanup log
        return (0, 0, 0)


class DependencyManifestEngine(BaseEngine):
    """依赖清单文件暴露 + 危险依赖版本识别（npm/pip/maven/ruby/go/composer/.NET）"""

    name = "dependency_manifest"
    description = "依赖清单文件暴露检测与危险依赖版本解析（SCA 前置）"
    #: 模式C（只追加不替代，2026-11-22 接线）：nuclei 的清单暴露模板族与引擎
    #: 「清单文件本身公开可访问」是同一事实（模板 matcher：包清单特征词 + 200 +
    #: Content-Type 判定）。全部落在 http/exposures/ ⇒ 暴露面板线
    #: (_panel_slices 含 'http/exposures') 会加载 ⇒ require_slices 与生产点逐字一致。
    #: **危险依赖版本判定不背书**：模板只判「文件暴露」，判不了版本区间；
    #: 那条线是引擎 DANGEROUS_PACKAGES 版本表独有的能力（库内 0 条版本区间模板）。
    NUCLEI_TEMPLATE_IDS = (
        "package-json", "composer-config", "pipfile-config",
        "symfony-lock-exposure", "python-requirements-disclosure",
        "go-mod-disclosure", "github-gemfile-files", "gradle-libs",
        "yarn-lock", "yarn-integrity-disclosure", "bun-lock", "pnpm-lock",
    )
    NUCLEI_REQUIRED_SLICES = ("http/exposures",)
    _TOOL_BACKING_TYPE_MARK = "依赖审计：信息暴露"

    _FORMAT_BY_BASENAME: Dict[str, str] = {
        "package.json": "npm_json",
        "package-lock.json": "npm_lock",
        "npm-shrinkwrap.json": "npm_lock",
        "yarn.lock": "yarn_lock",
        "pnpm-lock.yaml": "yarn_lock",
        "pom.xml": "maven",
        "gradle.lockfile": "gradle_lock",
        "composer.json": "composer_json",
        "composer.lock": "composer_lock",
        "Gemfile.lock": "gemfile_lock",
        "go.mod": "go_mod",
        "go.sum": "go_sum",
        "requirements.txt": "requirements",
        "poetry.lock": "poetry_lock",
        "Pipfile.lock": "pipfile_lock",
        "Pipfile": "pipfile",
        "deps.json": "deps_json",
        "project.lock.json": "deps_json",
        "packages.config": "packages_config",
    }

    # jackson-pom.xml / struts-pom.xml / requirements-extra.txt / requirements-more.txt …
    _SUFFIX_RULES: Tuple[Tuple[str, str], ...] = (
        ('-pom.xml', 'maven'),
        ('.csproj', 'packages_config'),
    )

    _PREFIX_RULES: Tuple[Tuple[str, str, Optional[str]], ...] = (
        ('requirements', 'requirements', '.txt'),
        ('deps', 'deps_json', '.json'),
    )

    _CONTENT_HINTS: Tuple[Tuple[str, str], ...] = (
        ('"lockfileVersion"', "npm_lock"),
        ('"node_modules/"', "npm_lock"),
        ("GEM\n  specs:", "gemfile_lock"),
        ("[[package]]", "poetry_lock"),
        ('"_meta"', "pipfile_lock"),
        ('"packages"', "composer_lock"),
    )

    DANGEROUS_PACKAGES: Dict[str, List[Tuple[Optional[str], str, str]]] = {
        "log4j-core": [(None, "Critical", "Apache Log4j 2.x 反序列化/JNDI 注入族（Log4Shell CVE-2021-44228 等）")],
        "log4j": [(None, "Critical", "Apache Log4j 1.x 反序列化利用链（CVE-2019-17571 等）")],
        "fastjson": [(None, "Critical", "Fastjson autoType 反序列化 RCE 族（CVE-2017-18349/CVE-2022-25845 等）")],
        "commons-collections": [(None, "Critical", "Apache Commons-Collections 反序列化 Gadget 链（CC1-CC7）")],
        "commons-collections4": [(None, "Critical", "Apache Commons-Collections4 反序列化 Gadget 链")],
        "xstream": [(None, "Critical", "XStream 反序列化 RCE 族（CVE-2021-21344 等）")],
        "struts2-core": [(None, "High", "Apache Struts2 OGNL 注入族（S2-045/S2-046/S2-057 等）")],
        "spring-core": [(None, "High", "Spring Framework 高危 CVE 族（SpEL 注入/Spring4Shell 上下文）")],
        "spring-web": [(None, "High", "Spring Web 高危 CVE 族")],
        "jackson-databind": [(None, "High", "Jackson-Databind 反序列化多 CVE（多态反序列化 Gadget）")],
        "shiro-core": [(None, "High", "Apache Shiro RememberMe 反序列化（CVE-2016-4437 等）")],
        "pyyaml": [("5.4", "High", "PyYAML < 5.4 full_load 反序列化 RCE（CVE-2020-1747/CVE-2020-14343）")],
        "jquery": [("3.0", "High", "jQuery < 3.0 XSS（CVE-2020-11022/11023 系列前置）")],
        "lodash": [("4.17.12", "High", "Lodash < 4.17.12 原型污染/命令注入族（CVE-2019-10744/CVE-2020-8203）")],
        "angular.js": [("1.8", "High", "AngularJS < 1.8 XSS 沙箱逃逸族")],
        "angularjs": [("1.8", "High", "AngularJS < 1.8 XSS 沙箱逃逸族")],
        "serialize-javascript": [("3.1", "High", "serialize-javascript < 3.1.0 任意代码执行（CVE-2020-7660）")],
        "dompurify": [("2.2.0", "High", "DOMPurify < 2.2.0 绕过 XSS（CVE-2020-26870）")],
        "jsonwebtoken": [("9.0", "High", "jsonwebtoken < 9.0 JWT 算法混淆/密钥泄露族（CVE-2022-23529 等）")],
        "minimist": [("1.2.6", "High", "Minimist < 1.2.6 原型污染（CVE-2020-7598/CVE-2021-44906）")],
        "axios": [("0.21.2", "High", "Axios < 0.21.2 SSRF/重定向敏感头泄露（CVE-2020-28168/CVE-2021-3749）")],
        "node-fetch": [("2.6.7", "High", "node-fetch < 2.6.7 转发敏感头至第三方（CVE-2022-0235）")],
        "ejs": [("3.1.7", "High", "EJS < 3.1.7 服务端模板注入 RCE（CVE-2022-29078）")],
        "express": [("4.17.3", "High", "Express < 4.17.3 qs ReDoS（CVE-2022-24999 前置）")],
        "django": [("3.2.12", "High", "Django < 3.2.12 目录遍历/SQL 注入多 CVE（CVE-2022-22818 等）")],
        "gunicorn": [("20.1", "High", "Gunicorn < 20.1 请求走私/分块解析（CVE-2021-28363 等）")],
        "nokogiri": [("1.13.6", "High", "Nokogiri < 1.13.6 XXE/实体注入族（CVE-2022-24836 等）")],
        "golang.org/x/text": [("0.3.8", "High", "golang.org/x/text < 0.3.8 语言标签解析 DoS（CVE-2021-38561/CVE-2022-32149）")],
        "guzzlehttp/guzzle": [("6.5.2", "High", "Guzzle < 6.5.2 请求头注入/CRLF（CVE-2019-10908 等）")],
        "jinja2": [("3.1.3", "High", "Jinja2 < 3.1.3 跨站脚本/沙箱逃逸（CVE-2024-22195 等）")],
        "setuptools": [("65.5.1", "High", "Setuptools < 65.5.1 包下载 RCE（CVE-2022-40897）")],
        "ws": [("7.4.6", "High", "ws < 7.4.6 DoS/DoS 大量并发（CVE-2021-32640 等）")],
    }

    _SEV_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

    _EVIDENCE_PACK_LIMIT = 10

    _MAX_ENDPOINTS = 50

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    @classmethod
    def _detect_format(cls, url_path: str, body: str) -> Optional[str]:
        """URL basename 精确表 → 后缀通配 → 内容强指纹 兜底。"""
        basename = url_path.rstrip("/").split("?")[0].split("/")[-1].lower()
        if basename in cls._FORMAT_BY_BASENAME:
            return cls._FORMAT_BY_BASENAME[basename]
        for key, fmt in cls._FORMAT_BY_BASENAME.items():
            if basename == key.lower():
                return fmt
        for suffix, fmt in cls._SUFFIX_RULES:
            if basename.endswith(suffix):
                return fmt
        for prefix, fmt, req_suffix in cls._PREFIX_RULES:
            if basename.startswith(prefix) and (req_suffix is None or basename.endswith(req_suffix)):
                return fmt
        head = (body or "")[:4096]
        for hint, fmt in cls._CONTENT_HINTS:
            if hint in head:
                return fmt
        return None

    # ------------------------------------------------------------------
    # List of format parsers: (name, version); return [] on parsing failure (fail-closed)
    # ------------------------------------------------------------------
    def _parse_npm_json(self, body: str) -> List[Tuple[str, str]]:
        data = json.loads(body)
        deps: Dict[str, str] = {}
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            section = data.get(key)
            if isinstance(section, dict):
                deps.update({str(k): str(v) for k, v in section.items()})
        out = []
        for name, ver in deps.items():
            m = re.match(r"^[~^]?v?(\d[^\s,)]*)", str(ver).strip())
            if m and m.group(1):
                out.append((name, m.group(1)))
        return out

    def _parse_npm_lock(self, body: str) -> List[Tuple[str, str]]:
        data = json.loads(body)
        out = []
        packages = data.get("packages")
        if isinstance(packages, dict):
            for path, info in packages.items():
                if not path or not isinstance(info, dict):
                    continue
                name = path.rsplit("node_modules/", 1)[-1]
                ver = str(info.get("version", "")).strip()
                if name and ver:
                    out.append((name, ver))
        elif isinstance(data.get("dependencies"), dict):
            def _walk(node: Dict, prefix: str = "") -> None:
                for name, info in node.items():
                    full = prefix + name
                    if isinstance(info, dict):
                        ver = str(info.get("version", "")).strip()
                        if ver:
                            out.append((full, ver))
                        if isinstance(info.get("dependencies"), dict):
                            _walk(info["dependencies"], full + "/")
            _walk(data["dependencies"])
        return out

    def _parse_yarn_lock(self, body: str) -> List[Tuple[str, str]]:
        out = []
        current_names: List[str] = []
        for raw in body.splitlines():
            line = raw.rstrip()
            if not line or line.lstrip().startswith("#"):
                continue
            if not line.startswith((" ", "\t")):
                head = line.rstrip(":").strip()
                if "@" in head and "," not in head and "resolution" not in head:
                    names = [h.rsplit("@", 1)[0].strip('"') for h in head.split(", ")]
                    current_names = [n for n in names if n]
                else:
                    current_names = []
            else:
                m = re.match(r'^\s+version\s+"?([^"\s]+)"?\s*$', line)
                if m and current_names:
                    for n in current_names:
                        out.append((n, m.group(1)))
                current_names = []
        return out

    def _parse_requirements(self, body: str) -> List[Tuple[str, str]]:
        out = []
        for raw in body.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", "-r ", "-e ", "--")):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*[=<>!~]+\s*([^\s;,]+)", line)
            if m:
                out.append((m.group(1), m.group(2)))
        return out

    def _parse_maven(self, body: str) -> List[Tuple[str, str]]:
        out = []
        deps_block = re.search(r"<dependencies>(.*?)</dependencies>", body, re.S)
        if deps_block:
            for dep in re.findall(r"<dependency>(.*?)</dependency>", deps_block.group(1), re.S):
                aid = re.search(r"<artifactId>\s*([^<>\s]+)\s*</artifactId>", dep)
                ver = re.search(r"<version>\s*([^<>\s]+)\s*</version>", dep)
                gid = re.search(r"<groupId>\s*([^<>\s]+)\s*</groupId>", dep)
                if aid and ver:
                    name = aid.group(1)
                    if gid and gid.group(1) and gid.group(1) not in ("junit", "org.junit.jupiter"):
                        name = f"{gid.group(1)}:{aid.group(1)}"
                    out.append((name, ver.group(1)))
        # Single dependency outside of dependenciesManagement (such as spring-pom fragment with only dependency without wrapping) - scan all dependency tags again.
        if not out:
            for dep in re.findall(r"<dependency>(.*?)</dependency>", body, re.S):
                aid = re.search(r"<artifactId>\s*([^<>\s]+)\s*</artifactId>", dep)
                ver = re.search(r"<version>\s*([^<>\s]+)\s*</version>", dep)
                if aid and ver:
                    out.append((aid.group(1), ver.group(1)))
        return out

    def _parse_gradle_lock(self, body: str) -> List[Tuple[str, str]]:
        out = []
        for raw in body.splitlines():
            line = raw.strip()
            # group:artifact:version=configuration
            m = re.match(r"^([\w.\-]+):([\w.\-]+):([^=\s]+)(?:\s*=.*)?$", line)
            if m:
                out.append((f"{m.group(1)}:{m.group(2)}", m.group(3)))
        return out

    def _parse_composer_json(self, body: str) -> List[Tuple[str, str]]:
        data = json.loads(body)
        deps: Dict[str, str] = {}
        for key in ("require", "require-dev"):
            section = data.get(key)
            if isinstance(section, dict):
                deps.update({str(k): str(v) for k, v in section.items()})
        out = []
        for name, ver in deps.items():
            if name == "php" or name.startswith("ext-"):
                continue
            m = re.match(r"^[vV]?(\d[^\s,)]*)", str(ver).strip())
            if m and m.group(1):
                out.append((name, m.group(1)))
        return out

    def _parse_composer_lock(self, body: str) -> List[Tuple[str, str]]:
        data = json.loads(body)
        out = []
        for section in ("packages", "packages-dev"):
            arr = data.get(section)
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict) and item.get("name") and item.get("version"):
                        out.append((str(item["name"]), str(item["version"])))
        return out

    def _parse_gemfile_lock(self, body: str) -> List[Tuple[str, str]]:
        out = []
        section = ''
        in_specs = False
        for raw in body.splitlines():
            if re.match(r'^\S', raw):
                section = raw.strip()
                in_specs = False
                continue
            stripped = raw.strip()
            if not stripped:
                continue
            if stripped == 'specs:':
                in_specs = section.upper() == 'GEM'
                continue
            if not in_specs:
                continue
            m = re.match(r'^([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)', stripped)
            if m:
                out.append((m.group(1), m.group(2)))
        return out

    def _parse_go_mod(self, body: str) -> List[Tuple[str, str]]:
        out = []
        in_require = False
        for raw in body.splitlines():
            line = raw.strip()
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line.startswith(")"):
                in_require = False
                continue
            if in_require:
                m = re.match(r"^([\w.\-/]+)\s+v([0-9][^\s+]*)(?:\s*//.*)?$", line)
                if m:
                    out.append((m.group(1), m.group(2)))
            elif line.startswith("require "):
                m = re.match(r"^require\s+([\w.\-/]+)\s+v([0-9][^\s+]*)", line)
                if m:
                    out.append((m.group(1), m.group(2)))
        return out

    def _parse_go_sum(self, body: str) -> List[Tuple[str, str]]:
        out = []
        seen = set()
        for raw in body.splitlines():
            parts = raw.split()
            if len(parts) >= 2:
                name, ver = parts[0], parts[1].lstrip("v")
                key = (name, ver)
                if key not in seen:
                    seen.add(key)
                    out.append((name, ver))
        return out

    def _parse_poetry_lock(self, body: str) -> List[Tuple[str, str]]:
        out = []
        cur_name = None
        cur_ver = None
        for raw in body.splitlines():
            line = raw.strip()
            if line == "[[package]]":
                if cur_name and cur_ver:
                    out.append((cur_name, cur_ver))
                cur_name = None
                cur_ver = None
            elif line.startswith("name") and "=" in line:
                cur_name = line.split("=", 1)[1].strip().strip('"').strip("'")
            elif line.startswith("version") and "=" in line:
                cur_ver = line.split("=", 1)[1].strip().strip('"').strip("'")
        if cur_name and cur_ver:
            out.append((cur_name, cur_ver))
        return out

    def _parse_pipfile_lock(self, body: str) -> List[Tuple[str, str]]:
        data = json.loads(body)
        out = []
        for section in ("default", "develop"):
            sect = data.get(section)
            if isinstance(sect, dict):
                for name, info in sect.items():
                    if isinstance(info, dict):
                        ver = str(info.get("version", "")).strip().lstrip("=<>~! ")
                        if ver:
                            out.append((name, ver))
        return out

    def _parse_pipfile(self, body: str) -> List[Tuple[str, str]]:
        out = []
        in_packages = False
        for raw in body.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                in_packages = line.lower() == "[packages]"
                continue
            if in_packages and "=" in line:
                name = line.split("=", 1)[0].strip().strip('"')
                m = re.search(r'"?([0-9][^"\s]*)"?', line.split("=", 1)[1])
                if name and m:
                    out.append((name, m.group(1)))
        return out

    def _parse_deps_json(self, body: str) -> List[Tuple[str, str]]:
        data = json.loads(body)
        deps = data.get("dependencies")
        if isinstance(deps, dict):
            return [(str(k), str(v)) for k, v in deps.items()]
        if isinstance(data, dict):
            flat = []
            for k, v in data.items():
                if k.startswith("_") or not isinstance(v, str):
                    continue
                if re.match(r"^\d+(\.\d+)*", v):
                    flat.append((k, v))
            return flat
        return []

    def _parse_packages_config(self, body: str) -> List[Tuple[str, str]]:
        out = []
        for m in re.finditer(r"<package\s+[^>]*id=\"([^\"]+)\"[^>]*version=\"([^\"]+)\"", body, re.I):
            out.append((m.group(1), m.group(2)))
        return out

    _PARSERS = {
        "npm_json": "_parse_npm_json",
        "npm_lock": "_parse_npm_lock",
        "yarn_lock": "_parse_yarn_lock",
        "requirements": "_parse_requirements",
        "maven": "_parse_maven",
        "gradle_lock": "_parse_gradle_lock",
        "composer_json": "_parse_composer_json",
        "composer_lock": "_parse_composer_lock",
        "gemfile_lock": "_parse_gemfile_lock",
        "go_mod": "_parse_go_mod",
        "go_sum": "_parse_go_sum",
        "poetry_lock": "_parse_poetry_lock",
        "pipfile_lock": "_parse_pipfile_lock",
        "pipfile": "_parse_pipfile",
        "deps_json": "_parse_deps_json",
        "packages_config": "_parse_packages_config",
    }

    def parse_packages(self, fmt: str, body: str) -> List[Tuple[str, str]]:
        """按格式分发解析；任何异常 → []（fail-closed，不产版本级证据）。"""
        method = self._PARSERS.get(fmt)
        if not method:
            return []
        try:
            result = getattr(self, method)(body or "")
            return result if isinstance(result, list) else []
        except Exception as exc:  # noqa: BLE001 - closed on parsing failure, only report baseline
            logger.debug("dependency_manifest: 解析失败 fmt=%s: %s", fmt, exc)
            return []

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    def check_dangerous(self, packages: List[Tuple[str, str]]) -> List[Tuple[str, str, str, str]]:
        """返回 [(name, version, severity, reason)]，只保留命中项。"""
        hits = []
        for name, version in packages:
            low = name.lower()
            for key, rules in self.DANGEROUS_PACKAGES.items():
                if key not in low and low != key:
                    if not (low.endswith(key) or low.endswith("/" + key) or low.endswith(":" + key) or ("." + key) in low):
                        continue
                best_sev = ""
                best_reason = ""
                for threshold, sev, reason in rules:
                    if threshold is None:
                        if _SEV_ORDER_GET(sev) > _SEV_ORDER_GET(best_sev):
                            best_sev, best_reason = sev, reason
                        continue
                    if _v3(version) < _v3(threshold):
                        if _SEV_ORDER_GET(sev) > _SEV_ORDER_GET(best_sev):
                            best_sev, best_reason = sev, reason
                if best_sev:
                    hits.append((name, version, best_sev, best_reason))
                    break
        return hits

    # ------------------------------------------------------------------
    # osv-scanner 外包通道（2026-11-25）：版本级判定外包，fail-closed 回退自研表
    # ------------------------------------------------------------------
    _OSV_TOOL_NAME = "osv-scanner"

    @staticmethod
    def _resolve_osv_binary() -> str:
        """osv-scanner 二进制解析（调用点内解析便于测试打桩；缺失返回空串）。"""
        try:
            from vulnclaw.core.utils import get_tool_path
        except Exception:  # noqa: BLE001 - 依赖缺席必须可见降级为自研路径，不炸引擎
            return ""
        return get_tool_path("osv-scanner") or ""

    @staticmethod
    def _parse_osv_json(text: str) -> List[Tuple[str, str, str, str]]:
        """osv-scanner --format json → [(name, version, severity, reason)]（fail-closed）。

        输出结构（v2.7.1 实测）：results[].packages[].package{name,version} +
        vulnerabilities[]（id / database_specific.severity，GHSA 族才有档位）+
        groups[]（ids / max_severity 数值 CVSS，PYSEC 族唯一的档位来源）。
        severity 取两来源的最高档；两者皆缺时保守取 High。
        """
        out: List[Tuple[str, str, str, str]] = []
        try:
            data = json.loads(text or "")
        except ValueError:
            return out
        if not isinstance(data, dict):
            return out
        for result in (data.get("results") or []):
            if not isinstance(result, dict):
                continue
            for pkg in (result.get("packages") or []):
                if not isinstance(pkg, dict):
                    continue
                info = pkg.get("package") or {}
                name = str((info or {}).get("name") or "").strip()
                version = str((info or {}).get("version") or "").strip()
                vulns = [v for v in (pkg.get("vulnerabilities") or []) if isinstance(v, dict)]
                groups = [g for g in (pkg.get("groups") or []) if isinstance(g, dict)]
                if not name or not version or (not vulns and not groups):
                    continue
                top = ""
                # ① database_specific.severity（GHSA 口径档位）
                ids: List[str] = []
                for v in vulns:
                    vid = str(v.get("id") or "").strip()
                    if vid:
                        ids.append(vid)
                    db = v.get("database_specific") or {}
                    mapped = _OSV_SEV_MAP.get(str((db or {}).get("severity") or "").upper(), "")
                    if mapped and _SEV_ORDER_GET(mapped) > _SEV_ORDER_GET(top):
                        top = mapped
                # ② groups[].max_severity（数值 CVSS）：实测 v2.7.1 对 PyPI/PYSEC 族输出的
                #    vuln 记录没有 database_specific/severity 字段，档位只在
                #    groups[].max_severity（2026-11-25 对 requirements.txt 实测取证）。
                top_score = ""
                for g in groups:
                    score = str(g.get("max_severity") or "").strip()
                    mapped = _cvss_score_to_sev(score)
                    if mapped and _SEV_ORDER_GET(mapped) > _SEV_ORDER_GET(top):
                        top = mapped
                    if score and (not top_score or _score_gt(score, top_score)):
                        top_score = score
                if not top:
                    top = "High"  # 无任何档位信息 ⇒ 保守 High
                gid_seen: List[str] = []
                for g in groups:
                    for gid in (g.get("ids") or []):
                        s = str(gid or "").strip()
                        if s and s not in gid_seen:
                            gid_seen.append(s)
                show_ids = gid_seen or ids
                uniq = list(dict.fromkeys(show_ids))
                head = ", ".join(uniq[:5])
                tail = " 等共 " + str(len(uniq)) + " 组" if len(uniq) > 5 else ""
                score_note = "；max CVSS " + top_score if top_score else ""
                reason = ("OSV 影响区间命中 " + str(len(groups) or len(vulns)) + " 组"
                          + "（判定源 osv-scanner：" + head + tail + score_note + "）")
                out.append((name, version, top, reason))
        return out

    async def _scan_osv(
        self, osv_bin: str, basename: str, body: str,
    ) -> Optional[List[Tuple[str, str, str, str]]]:
        """落盘临时 lockfile → osv-scanner 扫描 → 解析。

        返回 None = 扫描失败（调用方 fail-closed 回退自研表）；[] = 扫描成功且无命中
        （外包成功，OSV 为版本级裁决源）；非空 = 命中清单。任何异常都不外抛。
        """
        import shutil as _shutil
        import tempfile as _tempfile

        tmpdir = ""
        try:
            tmpdir = _tempfile.mkdtemp(prefix="vulnclaw-osv-")
            # 保留原始 basename：osv-scanner 按文件名嗅探提取器（requirements*/pom.xml/
            # package-lock.json 等模式；实测 2026-11-25 非 Lockfile 命名 rc=127）。
            # 末尾补换行：实测 requirements 解析器对无换行收尾的文件可能提取 0 包。
            lock_path = os.path.join(tmpdir, basename)
            with open(lock_path, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(body if body.endswith("\n") else body + "\n")
            from vulnclaw.core.tool_registry import run_tool
            # --output-file 直读文件：run_tool 的 stdout 有截断上限（实测 5000 字符，
            # 2026-11-25 对 django 单包报告取证即触顶），大报告会被腰斩成非法 JSON
            # ⇒ 解析必须绕开 stdout 通道（stdout 仅作诊断兜底）。
            out_path = os.path.join(tmpdir, "osv_out.json")
            result = await run_tool(
                self._OSV_TOOL_NAME,
                args=["scan", "source", "--lockfile=" + lock_path, "--format", "json",
                      "--output-file=" + out_path],
                timeout=_OSV_TIMEOUT_S,  # 模块级常量（settings 已把 tempfile 钉到 _runtime_cache/tmp）
            )
            stdout = str((result or {}).get("stdout") or "")
            if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
                with open(out_path, encoding="utf-8", errors="replace") as fh:
                    stdout = fh.read()
            if not stdout.strip():
                logger.info(
                    "dependency_manifest: osv-scanner 无 stdout（rc=%s）⇒ fail-closed 回退自研表",
                    (result or {}).get("returncode"),
                )
                return None
            # 0 包提取（嗅探失败 / 内容解析不出包）⇒ 结论不可信：绝不把「没解析出来」
            # 当成「干净」（fail-open 红线）⇒ fail-closed 回退自研表。有包提取但 0 命中
            # 才是真正的「外包成功且干净」。
            raw_pkg_count = 0
            try:
                raw = json.loads(stdout)
                if isinstance(raw, dict):
                    for r in (raw.get("results") or []):
                        if isinstance(r, dict) and isinstance(r.get("packages"), list):
                            raw_pkg_count += len(r["packages"])
            except ValueError:
                raw_pkg_count = -1  # 非法 JSON：交由下方非 JSON 判定统一回退
            if raw_pkg_count == 0:
                logger.info(
                    "dependency_manifest: osv-scanner 提取 0 包（rc=%s）⇒ 结论不可信，回退自研表",
                    (result or {}).get("returncode"),
                )
                return None
            if raw_pkg_count < 0 or not stdout.lstrip().startswith(("{", "[")):
                logger.info("dependency_manifest: osv-scanner 输出非 JSON ⇒ fail-closed 回退自研表")
                return None
            return self._parse_osv_json(stdout)
        except Exception as exc:  # noqa: BLE001 - 任何失败都回退自研路径，不炸引擎
            logger.info("dependency_manifest: osv-scanner 扫描失败（fail-closed 回退自研表）: %s", exc)
            return None
        finally:
            if tmpdir:
                _shutil.rmtree(tmpdir, ignore_errors=True)

    async def _check_dangerous_versioned(
        self, basename: str, body: str, fmt: str, packages: List[Tuple[str, str]],
    ) -> Tuple[List[Tuple[str, str, str, str]], str]:
        """版本级判定：优先外包 osv-scanner（锁文件 → OSV 影响区间），fail-closed 回退自研表。

        返回 (hits, judge_source)；judge_source ∈ {"osv-scanner", "builtin"}。
        基线「信息暴露」finding 与本判定无关，始终由 _scan_single 自有通道产出。
        """
        osv_bin = self._resolve_osv_binary()
        if osv_bin and fmt in OSV_LOCKFILE_FORMATS and str(body or "").strip():
            osv_hits = await self._scan_osv(osv_bin, basename, body)
            if osv_hits is not None:
                return osv_hits, "osv-scanner"
            # None = 扫描失败 ⇒ 落到自研 fail-closed 路径
        return self.check_dangerous(packages), "builtin"

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """路由层：优先消费 kwargs["endpoints"] 里的清单文件 URL，逐个扫描后合并。

        2026-10-20 修复：全局调度只把**扫描根**当 target 传进来（phases_taskgen 的
        `global_scan` 任务 target=self.target），而本引擎按「URL basename」识别清单
        格式 —— 根路径 path="/" 必然识别不出格式，于是 `if not fmt: return findings`
        一次请求都不发，20 个依赖清单端点全部零检出（引擎自身可用，纯路由问题）。
        故此处消费调用方给的 endpoints 候选池：取 path → _detect_format 过滤（只留
        真清单文件）→ 去重保序 → 最多 _MAX_ENDPOINTS 个，逐个走单 URL 逻辑并合并。
        无候选（没传 / 传空 / 全是非清单 URL）⇒ 完全维持原行为，只扫 target，零回归。
        """
        candidates: List[str] = []
        seen = set()
        for url in (kwargs.get("endpoints") or []):
            if not isinstance(url, str) or not url:
                continue
            clean = url.split("?")[0].rstrip("/")
            url_path = clean.split("://", 1)[-1].split("/", 1)
            ep_path = "/" + url_path[1] if len(url_path) > 1 else "/"
            if not self._detect_format(ep_path, ""):
                continue
            if clean in seen:
                continue
            seen.add(clean)
            candidates.append(clean)
            if len(candidates) >= self._MAX_ENDPOINTS:
                break
        if not candidates:
            return self._apply_tool_backing_manifest(
                await self._scan_single(target, session), target)
        findings: List[Dict] = []
        for url in candidates:
            try:
                findings.extend(await self._scan_single(url, session))
            except Exception as exc:  # noqa: BLE001 - point exceptions must not interrupt other lists
                logger.debug("dependency_manifest: 清单扫描失败 %s: %s", url, exc)
        return self._apply_tool_backing_manifest(findings, target)

    def _apply_tool_backing_manifest(self, findings: List[Dict], target: str) -> List[Dict]:
        """模式C背书：nuclei 清单暴露模板独立命中同一事实 ⇒ 给「信息暴露」行补工具出处。

        口径（与 core/tool_judges.py 三态、docs/ENGINE_TOOL_JUDGE_POLICY.md §4.6.2 一致）：
        · 只背书，不替代：不改 severity / type / confidence，不新增工具独有条目；
        · 工具没跑过（None）或没命中同一清单文件 ⇒ 原样返回（绝不闭嘴）；
        · **危险依赖版本行不背书**（模板判不了版本区间，是另一件事）；
        · 零新增网络请求：只读共享命中索引。
        """
        if not findings:
            return findings
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(target,
                                  template_any=self.NUCLEI_TEMPLATE_IDS,
                                  require_slices=self.NUCLEI_REQUIRED_SLICES,
                                  type_prefix="Nuclei", source="nuclei")
        except Exception as exc:  # noqa: BLE001 - 背书失败不得影响引擎结论
            logger.debug("dependency_manifest: 工具背书查询失败（忽略）: %s", exc)
            return findings
        if not _hits:
            return findings
        try:
            from urllib.parse import urlsplit
        except Exception:  # noqa: BLE001
            return findings
        _by_path: Dict[str, Dict] = {}
        for _hit in _hits:
            _p = urlsplit(str(_hit.get("parameter") or _hit.get("matched") or "")).path
            _key = (_p or "/").rstrip("/").lower() or "/"
            _by_path.setdefault(_key, _hit)
        for _f in findings:
            _ftype = str(_f.get("type") or "")
            if self._TOOL_BACKING_TYPE_MARK not in _ftype:
                continue
            _p = urlsplit(str(_f.get("url") or "")).path
            _key = (_p or "/").rstrip("/").lower() or "/"
            _hit = _by_path.get(_key)
            if not _hit:
                continue
            _f["judged_by"] = str(_hit.get("judged_by") or "tool:nuclei")
            _f["template_id"] = str(_hit.get("template_id") or "package-json")
            _f["tool_severity"] = str(_hit.get("severity") or "")
            _f["evidence"] = (
                str(_f.get("evidence") or "")
                + f"；工具模板 {_f['template_id']} 独立命中同一事实"
                  f"（模板档位 {_f['tool_severity']}，清单文件公开可访问）"
            )
        return findings

    async def _scan_single(self, target: str, session) -> List[Dict]:
        """单 URL：识别 → GET → 解析 → 两级 finding（原 scan 主体，逻辑未改）。"""
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        url_path = base.split("://", 1)[-1].split("/", 1)
        path = "/" + url_path[1] if len(url_path) > 1 else "/"
        fmt = self._detect_format(path, "")
        if not fmt:
            return findings
        try:
            resp = await async_get(base, session=session, timeout=settings.timeout, no_retry=True)
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            return findings
        if not resp or resp[0] != 200:
            return findings
        body = resp[1] or ""
        if not isinstance(body, str) or not body.strip():
            return findings
        packages = self.parse_packages(fmt, body)
        basename = path.split("/")[-1]
        if not packages:
            findings.append({
                "url": base,
                "parameter": "",
                "payload": basename,
                "type": "依赖清单泄露（依赖审计：信息暴露）",
                "severity": "Medium",
                "engine_confidence": "中",
                "confidence": "medium",
                "evidence": f"依赖清单文件 {basename} 可公开访问（状态 {resp[0]}），内容无法解析出依赖包（fail-closed），文件本身泄露项目技术栈信息",
                "recommendation": "从 Web 根目录移除依赖清单（package.json/pom.xml/requirements.txt 等），或在 Web 服务器/WAF 层拦截",
            })
            return findings
        # Baseline finding (Medium, type includes 'dependency audit')
        preview = ", ".join(f"{n}=={v}" for n, v in packages[: self._EVIDENCE_PACK_LIMIT])
        more = f" 等 {len(packages)} 个" if len(packages) > self._EVIDENCE_PACK_LIMIT else ""
        findings.append({
            "url": base,
            "parameter": "",
            "payload": basename,
            "type": "依赖清单泄露（依赖审计：信息暴露）",
            "severity": "Medium",
            "engine_confidence": "中",
            "confidence": "high",
            "evidence": f"依赖清单文件 {basename} 可公开访问（状态 {resp[0]}），解析出 {len(packages)} 个依赖（前 {min(len(packages), self._EVIDENCE_PACK_LIMIT)} 个）：{preview}{more}",
            "recommendation": "从 Web 根目录移除依赖清单，或在 Web 服务器/WAF 层拦截",
        })
        # 版本级判定：优先外包 osv-scanner（锁文件 → OSV 影响区间），缺二进制/失败
        # fail-closed 回退自研 DANGEROUS_PACKAGES（判定源写进 evidence，可复核）。
        hits, judge_source = await self._check_dangerous_versioned(basename, body, fmt, packages)
        if hits:
            top_sev = "High"
            top_rank = 0
            lines = []
            pkg_entries = []
            for name, version, sev, reason in hits:
                lines.append(f"{name}=={version} → {sev}：{reason}")
                if _SEV_ORDER_GET(sev) > top_rank:
                    top_rank = _SEV_ORDER_GET(sev)
                    top_sev = sev
                pkg_entries.append({"name": name, "version": version})
            if judge_source == "osv-scanner":
                evidence_head = (
                    f"依赖清单 {basename} 命中 OSV 影响区间 {len(hits)} 包"
                    "（版本级判定外包 osv-scanner，扫锁文件 → OSV 区间）："
                )
            else:
                evidence_head = f"依赖清单 {basename} 命中危险包特征 {len(hits)} 项："
            findings.append({
                "url": base,
                "parameter": "",
                "payload": basename,
                "type": "依赖清单泄露（依赖审计：危险依赖版本）",
                "severity": top_sev,
                "engine_confidence": "高",
                "confidence": "high",
                "evidence": evidence_head + _NL.join(lines),
                "packages": pkg_entries,
                "recommendation": "升级到安全版本并重新审计传递依赖；对反序列化族组件优先排查利用面",
            })
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


def _SEV_ORDER_GET(sev: str) -> int:
    return DependencyManifestEngine._SEV_ORDER.get(sev or "", 0)
