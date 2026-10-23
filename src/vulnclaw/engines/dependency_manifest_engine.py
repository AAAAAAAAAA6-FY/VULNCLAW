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
     （ai/v100/phases/phases_taskgen._gen_cve_task 读
     thirdparty/nuclei-templates/cve_index —— 本引擎只备好结构化数据，
     不重复其职责）。
"""
import json
import re
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine

# real-newline constant（避免源码里出现转义歧义）
_NL = chr(10)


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
    except Exception:  # noqa: BLE001 - 版本畸形时按 (0,0,0) 兜底
        return (0, 0, 0)


class DependencyManifestEngine(BaseEngine):
    """依赖清单文件暴露 + 危险依赖版本识别（npm/pip/maven/ruby/go/composer/.NET）"""

    name = "dependency_manifest"
    description = "依赖清单文件暴露检测与危险依赖版本解析（SCA 前置）"

    # ---- 清单文件名 → 解析器（URL basename 命中）----
    # 变体：spring-pom/fastjson-pom/jackson-pom/struts-pom 等 *-pom.xml 与
    # requirements-*.txt 都通过后缀通配归入同格式解析器。
    _FORMAT_BY_BASENAME: Dict[str, str] = {
        "package.json": "npm_json",
        "package-lock.json": "npm_lock",
        "npm-shrinkwrap.json": "npm_lock",
        "yarn.lock": "yarn_lock",
        "pnpm-lock.yaml": "yarn_lock",  # 近似 yaml 锁格式，宽松解析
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

    # basename 后缀通配（精确表未命中时）：spring-pom.xml / fastjson-pom.xml /
    # jackson-pom.xml / struts-pom.xml / requirements-extra.txt / requirements-more.txt …
    # basename 后缀通配（精确表未命中时）：spring-pom.xml / fastjson-pom.xml /
    # jackson-pom.xml / struts-pom.xml 等变体 pom
    _SUFFIX_RULES: Tuple[Tuple[str, str], ...] = (
        ('-pom.xml', 'maven'),
        ('.csproj', 'packages_config'),
    )

    # 前缀通配（可带可选后缀约束）：requirements-*.txt / deps-*-extra.json …
    _PREFIX_RULES: Tuple[Tuple[str, str, Optional[str]], ...] = (
        ('requirements', 'requirements', '.txt'),
        ('deps', 'deps_json', '.json'),
    )

    # 内容指纹兜底（文件名未识别但 body 明显是清单时仍可用；保守，仅强指纹）
    _CONTENT_HINTS: Tuple[Tuple[str, str], ...] = (
        ('"lockfileVersion"', "npm_lock"),
        ('"node_modules/"', "npm_lock"),
        ("GEM\n  specs:", "gemfile_lock"),
        ("[[package]]", "poetry_lock"),
        ('"_meta"', "pipfile_lock"),
        ('"packages"', "composer_lock"),
    )

    # ---- 危险包特征表 ----
    # (包名小写, 阈值版本或 None) -> (severity, 理由)
    # None = 任意版本都危险（组件族本身高危，如反序列化利用链入口）。
    # 阈值语义：版本 < 阈值 才升级（_v3 比较区间的开区间下界）。
    DANGEROUS_PACKAGES: Dict[str, List[Tuple[Optional[str], str, str]]] = {
        # —— Critical：反序列化 / RCE 族 ——
        "log4j-core": [(None, "Critical", "Apache Log4j 2.x 反序列化/JNDI 注入族（Log4Shell CVE-2021-44228 等）")],
        "log4j": [(None, "Critical", "Apache Log4j 1.x 反序列化利用链（CVE-2019-17571 等）")],
        "fastjson": [(None, "Critical", "Fastjson autoType 反序列化 RCE 族（CVE-2017-18349/CVE-2022-25845 等）")],
        "commons-collections": [(None, "Critical", "Apache Commons-Collections 反序列化 Gadget 链（CC1-CC7）")],
        "commons-collections4": [(None, "Critical", "Apache Commons-Collections4 反序列化 Gadget 链")],
        "xstream": [(None, "Critical", "XStream 反序列化 RCE 族（CVE-2021-21344 等）")],
        # —— High：已知高危组件族 / 旧版本 ——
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

    # severity 棘轮
    _SEV_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

    # 包数截断展示上限
    _EVIDENCE_PACK_LIMIT = 10

    # 一次 scan 内最多消费的清单端点候选数（防端点池过大造成请求风暴）
    _MAX_ENDPOINTS = 50

    # ------------------------------------------------------------------
    # 文件名识别
    # ------------------------------------------------------------------
    @classmethod
    def _detect_format(cls, url_path: str, body: str) -> Optional[str]:
        """URL basename 精确表 → 后缀通配 → 内容强指纹 兜底。"""
        basename = url_path.rstrip("/").split("?")[0].split("/")[-1].lower()
        if basename in cls._FORMAT_BY_BASENAME:
            return cls._FORMAT_BY_BASENAME[basename]
        # 大小写不敏感再试一次（Windows 服务器常这样）：
        for key, fmt in cls._FORMAT_BY_BASENAME.items():
            if basename == key.lower():
                return fmt
        for suffix, fmt in cls._SUFFIX_RULES:
            if basename.endswith(suffix):
                return fmt
        for prefix, fmt, req_suffix in cls._PREFIX_RULES:
            if basename.startswith(prefix) and (req_suffix is None or basename.endswith(req_suffix)):
                return fmt
        # 内容指纹兜底（保守，只认强指纹）
        head = (body or "")[:4096]
        for hint, fmt in cls._CONTENT_HINTS:
            if hint in head:
                return fmt
        return None

    # ------------------------------------------------------------------
    # 各格式解析器：(name, version) 列表；解析失败返回 []（fail-closed）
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
            # lockfileVersion 1 的旧结构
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
                # 顶级条目：lodash@^4.17.0, lodash@^4:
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
        # 简易 XML 抽取（避免引外部解析器；标签属性容错）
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
        # dependenciesManagement 之外的单依赖（如 spring-pom 片段只有 dependency 无包裹）——再扫一遍全部 dependency 标签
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
        # 兜底：扁平 {name: version} 结构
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
        except Exception as exc:  # noqa: BLE001 - 解析失败 fail-closed 只报基线
            logger.debug("dependency_manifest: 解析失败 fmt=%s: %s", fmt, exc)
            return []

    # ------------------------------------------------------------------
    # 危险包升级判定
    # ------------------------------------------------------------------
    def check_dangerous(self, packages: List[Tuple[str, str]]) -> List[Tuple[str, str, str, str]]:
        """返回 [(name, version, severity, reason)]，只保留命中项。"""
        hits = []
        for name, version in packages:
            low = name.lower()
            for key, rules in self.DANGEROUS_PACKAGES.items():
                if key not in low and low != key:
                    # 组件名匹配：精确名或路径包含（scope/前缀如 org.apache.logging.log4j:log4j-core）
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
                    break  # 一个包只报一次（首条匹配键）
        return hits

    # ------------------------------------------------------------------
    # scan：识别 → GET → 解析 → 两级 finding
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
                continue  # 非清单文件 URL：不浪费请求
            if clean in seen:
                continue
            seen.add(clean)
            candidates.append(clean)
            if len(candidates) >= self._MAX_ENDPOINTS:
                break
        if not candidates:
            return await self._scan_single(target, session)
        findings: List[Dict] = []
        for url in candidates:
            try:
                findings.extend(await self._scan_single(url, session))
            except Exception as exc:  # noqa: BLE001 - 单点异常不得中断其它清单
                logger.debug("dependency_manifest: 清单扫描失败 %s: %s", url, exc)
        return findings

    async def _scan_single(self, target: str, session) -> List[Dict]:
        """单 URL：识别 → GET → 解析 → 两级 finding（原 scan 主体，逻辑未改）。"""
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        url_path = base.split("://", 1)[-1].split("/", 1)
        path = "/" + url_path[1] if len(url_path) > 1 else "/"
        fmt = self._detect_format(path, "")
        if not fmt:
            return findings  # 非清单 URL：零行为
        try:
            resp = await async_get(base, session=session, timeout=settings.timeout, no_retry=True)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return findings
        if not resp or resp[0] != 200:
            return findings  # 404/重定向等：无 finding
        body = resp[1] or ""
        if not isinstance(body, str) or not body.strip():
            return findings  # 空 body：无 finding
        # 二次确认格式（内容兜底），解析
        packages = self.parse_packages(fmt, body)
        basename = path.split("/")[-1]
        if not packages:
            # fail-closed：解析不出包 → 只报基线（文件本身暴露）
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
        # 基线 finding（Medium，type 含「依赖审计」）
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
        # 升级 finding（命中危险包表）
        hits = self.check_dangerous(packages)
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
            findings.append({
                "url": base,
                "parameter": "",
                "payload": basename,
                "type": "依赖清单泄露（依赖审计：危险依赖版本）",
                "severity": top_sev,
                "engine_confidence": "高",
                "confidence": "high",
                "evidence": f"依赖清单 {basename} 命中危险包特征 {len(hits)} 项：" + _NL.join(lines),
                "packages": pkg_entries,  # 供下游 CVE 索引比对（phases_taskgen._gen_cve_task）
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
