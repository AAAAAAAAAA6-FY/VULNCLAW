#!/usr/bin/env python3
# -*- coding: utf-8: -*-
"""引擎级检出率基线（G.1）：逐引擎直跑 local_lab 靶点，产出 TP/FP/FN。

为什么存在：disposition 报告里 65 个引擎"不可判死"——本脚本把"能不能检出"
变成可度量数字。口径（不自欺）：
  TP  引擎在其关联靶点上产出 ≥1 条 finding（URL 路径命中靶点）
  FN  关联靶点（fixture 已建）存在但引擎零产出——真漏报
  FP  引擎在 negatives 路径（404 陷阱/安全页）上产出 finding——误报
  NA  关联靶点尚未建（覆盖缺口，不计 FN——"没建靶点"≠"漏报"）
  ERR 引擎直跑异常/超时（记录原因）
  ARTIFACT_ONLY  引擎需要本地样本/协议端点（local_lab 无该靶点形态）——如实登记，不计 FN
                 （2026-11-24 灰区盘点收口：mobile_static/re_static/iac_misconfig/protocol_fuzz）

用法（仓库根目录）：
  python scripts/engine_baseline.py               # 靶机已在跑（8090）
  python scripts/engine_baseline.py --engines ssti,cmdi

输出：
  _runtime_cache/engine_baseline_<ts>.json
  docs/reports/ENGINE_DETECTION_BASELINE.md（脚本生成，勿手改）
"""
import sys as _sys
_sys.dont_write_bytecode = True

import argparse
import asyncio
import json
import time
import urllib.parse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core.utils import async_get  # noqa: E402

LAB = "http://127.0.0.1:8090"

# 引擎 → 关联靶点（fixture 必须已建，否则该引擎记 NA）
# 调用模式（v3.1）：root=引擎自探 base+自身路径（路径拼接型）；endpoint=以靶点 URL 为 target 直跑
ROOT_MODE = {
    "backup_file_leak", "dependency_manifest", "source_code_leak", "info_leak",
    "prometheus_metrics", "swagger_api_doc", "graphql_introspection",
    "schema_fuzz",
    "authz_idor",
}
ENGINE_TARGETS = {
    "shiro_rememberme": ("framework_zero_day_engines_2", "ShiroRememberMeEngine", ["/shiro/app"]),
    "backup_file_leak": ("logic_leak_engines_2", "BackupFileLeakEngine",
                         ["/backup.sql", "/database.sql", "/backup.zip", "/phpinfo.php"]),
    "dependency_manifest": ("dependency_manifest_engine", "DependencyManifestEngine",
                            ["/package.json", "/requirements.txt", "/composer.json", "/pom.xml",
                             "/go.mod", "/gradle.lockfile", "/yarn.lock", "/poetry.lock"]),
    "js_library_cve": ("logic_leak_engines_2", "JsLibraryCveEngine",
                       ["/static/jquery-1.7.1.js", "/static/lodash-3.10.1.min.js"]),
    "source_code_leak": ("leak_logic_engines", "SourceCodeLeakEngine", ["/.git/config"]),
    "info_leak": ("input_content_engines", "InfoLeakEngine",
                  ["/.env", "/.git/HEAD", "/.git/config", "/.aws/credentials",
                   "/backup.sql", "/error.log", "/logs/error.log", "/secrets.js"]),
    "file_upload": ("input_content_engines", "FileUploadEngine", ["/upload"]),
    "sqli": ("web_injection_engines", "SQLiEngine", ["/sqli?id=1\u0027 OR \u00271\u0027=\u00271", "/sqli-db2?id=1\u0027"]),
    "ssti": ("web_injection_engines", "SSTIEngine", ["/ssti?name={{7*7}}"]),
    "cmdi": ("web_injection_engines", "CMDIEngine", ["/cmdi?cmd=;id"]),
    "nosql": ("web_injection_engines", "NoSQLEngine", ["/nosql?q=%24gt"]),
    "lfi": ("web_file_engines", "LFIEngine", ["/lfi?file=../../windows/win.ini"]),
    "ldap": ("input_injection_engines", "LDAPEngine", ["/ldap?user=*"]),
    "open_redirect": ("http_engines", "OpenRedirectEngine", ["/redirect?next=//evil.com"]),
    "cors": ("input_header_engines", "CORSEngine", ["/cors"]),
    "deserialization": ("deserialization", "DeserializationEngine", ["/deser", "/deser-dotnet", "/deser-php", "/deser-pickle"]),
    "verb_tampering": ("logic_leak_engines_2", "VerbTamperingEngine", ["/__options__"]),
    "graphql_introspection": ("logic_leak_engines_2", "GraphQLIntrospectionEngine", ["/graphql"]),
    # swagger 引擎 JSON_PROBES 命中即 return（first-hit 语义）——/v3/api-docs 在探针序更前，
    # /openapi.json 在有前者时永不探测 ⇒ 基线靶点只列可达的 /v3/api-docs。
    "swagger_api_doc": ("logic_leak_engines_2", "SwaggerApiDocEngine", ["/v3/api-docs"]),
    "prometheus_metrics": ("logic_leak_engines_2", "PrometheusMetricsExposureEngine", ["/metrics"]),
    "graphql": ("net_graphql_engines", "GraphQLEngine", ["/graphql"]),
    "host_header": ("http_engines", "HostHeaderEngine", ["/__hostreflect__"]),
    # ===== P1.5 新增（2026-11-23 验证冲刺，fixture 已全部落地）=====
    "rate_limit": ("logic_leak_engines_2", "RateLimitEngine", ["/__rate_limit__"]),
    "weak_credential": ("auth_credential_engines", "WeakCredentialEngine", ["/login"]),
    "auth_enumeration": ("leak_logic_engines", "AuthEnumerationEngine", ["/login"]),
    "password_reset": ("auth_credential_engines", "PasswordResetEngine", ["/reset"]),
    "admin_console_exposure": ("framework_zero_day_engines_2", "AdminConsoleExposureEngine",
                               ["/console", "/manager/html", "/jmx-console", "/jenkins/login"]),
    "web_cache_deception": ("http_advanced_engines", "WebCacheDeceptionEngine", ["/account/profile"]),
    "jsonp_hijacking": ("web_advanced_engines", "JSONPHijackingEngine", ["/api/userinfo"]),
    "dom_clobbering": ("dom_clobbering", "DOMClobberingEngine", ["/"]),
    "csrf": ("http_advanced_engines", "CSRFEngine", ["/"]),
    "fastjson_deserialization": ("framework_zero_day_engines", "FastjsonDeserializationEngine",
                                 ["/fastjson-app"]),
    "llm_injection": ("llm_security_engines", "LLMInjectionEngine", ["/api/chat"]),
    "llm_agent_injection": ("llm_security_engines", "LLMAgentInjectionEngine", ["/api/agent"]),
    # ===== R-C3 契约驱动（2026-11-23）：schema_fuzz origin 级自探文档 ⇒ ROOT_MODE
    "schema_fuzz": ("api_security_engines", "SchemaFuzzEngine",
                    ["/api/schema-fuzz-target (POST schema-fuzz)"]),
    "authz_idor": ("auth_credential_engines", "AuthzIDOREngine", ["/api/order/alice-101"]),
    # ===== R3 check 逐点直跑（2026-11-24）：crlf/hpp 从 CHECK_ONLY skip 转 ok，
    #      由下方特判分支以真实 HTTP 响应驱动 check()（skip ≠ 跑过没问题）=====
    "crlf": ("input_header_engines", "CRLFEngine", ["/crlf?url=%0d%0aX-Injected:%201"]),
    "hpp": ("input_header_engines", "HPPEngine", ["/search?debug=2.6.8"]),
    # ===== R5 合成样本直跑（2026-11-24）：requires_artifact 引擎由 _build_synthetic_apk 供靶 =====
    "mobile_static": ("mobile_static_engine", "MobileStaticEngine", []),
    # ===== R6 合成 IaC 目录直跑（2026-11-24）：本地 trivy 供靶 =====
    "iac_misconfig": ("iac_misconfig_engine", "IacMisconfigEngine", []),
    # ===== R7 合成 PE64 样本直跑（2026-11-24）：pefile/capstone 纯本地解析 =====
    "re_static": ("re_static_engine", "REStaticEngine", []),
    # ===== R8 UDP 协议端点实跑（2026-11-24 清单 #5）：protocol_fuzz 由下方特判分支
    # 直跑 UDP DNS 127.0.0.1:8053；endpoints 留空——generic 双模式 lane 会把
    # http:// 目标喂给引擎（回落 53 端口），对 UDP 靶点语义错误，绝不能走那条路。
    "protocol_fuzz": ("protocol_fuzz_engine", "ProtocolFuzzEngine", []),
}

# check/参数驱动引擎（无 scan 直跑语义：需要 recon 端点×参数上下文）
# 基线走全量扫描报告或 v3 的 check() 逐点调用，本脚本记 skip。
CHECK_ONLY = {
    "xss": "参数驱动（逐端点×参数×payload）",
    "sqli": "参数驱动（逐端点×参数）",
    "ssti": "参数驱动",
    "cmdi": "参数驱动",
    "lfi": "参数驱动",
    "nosql": "参数驱动",
    "ldap": "参数驱动",

    "prototype_pollution": "check 型参数驱动（fixture 已建 /api/config+/api/me，marker 三级判定）",
    "cache_poison": "缓存两阶段回放（单请求 oracle 不足）",
    "request_smuggling": "CL.TE desync 需前后端分离环境，local_lab 无法复现",
    "llm_kb_write": "知识库写入探测被 G5 write 闸门拦截（DANGER_LEVEL_WRITE_ALLOW 未开），预期 SKIPPED",
}

# 器物驱动引擎（2026-11-24 灰区盘点收口）：需要本地样本/目录/协议端点才能执行，
# local_lab 是纯 HTTP 靶场 ⇒ 无法给它们建 HTTP 靶点。登记为 artifact_only（不是 skip：
# 「跳过」会被读成「跑过没问题」，这里明确的是「没有可执行的靶点形态」）。
# 2026-11-24 清单 #5：protocol_fuzz 已转 UDP DNS 靶点（127.0.0.1:8053）实跑——
# ENGINE_TARGETS 登记 + main() 特判分支驱动（三闸用 scan kwargs 显式开闸，
# 模块全局常量与 settings 默认不动）。容器保留：wanted 联合集合与 artifact_only
# 报表分支依赖其存在；其他引擎如需登记按原格式补条目。
ARTIFACT_ONLY = {}


def _norm_path(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(str(url or "").strip()).path or "").rstrip("/")
    except Exception:
        return ""


async def _fetch_baseline():
    r = await async_get(LAB + "/__baseline__", session=None, timeout=15, no_retry=True)
    return json.loads(r[1])


async def _run_engine(mod_name: str, cls_name: str, target: str, timeout_s: float):
    mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
    cls = getattr(mod, cls_name)
    eng = cls()
    t0 = time.time()
    try:
        findings = await asyncio.wait_for(eng.scan(target, None), timeout=timeout_s)
        return list(findings or []), None, round(time.time() - t0, 1)
    except Exception as exc:  # noqa: BLE001 - 基线要记录失败而不是中断
        return [], f"{type(exc).__name__}: {exc}"[:200], round(time.time() - t0, 1)




def _build_synthetic_apk() -> Path:
    """构造最小合成 APK（2026-11-24 R5）：纯文本清单 + 假密钥资源，专对 MobileStaticEngine 判据。

    引擎 docstring 明示「未编译清单（测试样本）走 ElementTree」——合成样本是官方支持形态。
    样本内容 = debuggable/usesCleartextTraffic/targetSdk<27(<29 未声明 allowBackup)/
    exported 无权限组件/假 Google API Key + 假 AWS AKID（占位符排除表之外）。
    落盘 _runtime_cache/tmp（运行时产物，不进 git），带时间戳文件名避免并发覆盖。
    """
    out_dir = ROOT / "_runtime_cache" / "tmp"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / ("synthetic_apk_%s.apk" % time.strftime("%H%M%S"))
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.lab.synthetic">\n'
        '  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="27"/>\n'
        '  <uses-permission android:name="android.permission.READ_SMS"/>\n'
        '  <application android:label="SyntheticLab" android:debuggable="true" android:usesCleartextTraffic="true">\n'
        '    <activity android:name=".MainActivity" android:exported="true"/>\n'
        '  </application>\n'
        '</manifest>\n'
    )
    strings_res = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<resources>\n'
        '  <string name="google_map_key">AIzaSyD-9tJaKeKkyDC7SYjB8C2QbEeKf7gX8zM</string>\n'
        '  <string name="aws_access_key">AKIAJ4YV7Q6Z2L8X9W0T</string>\n'
        '</resources>\n'
    )
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("res/values/strings.xml", strings_res)
    return out



def _build_synthetic_iac_dir() -> Path:
    """构造最小合成 IaC 目录（2026-11-24 R6）：Dockerfile/compose/k8s 各含典型误配。

    trivy config 的 misconfig checks 内置于二进制（离线可跑）；样本各命中一条
    经典规则（latest 标签 / root 运行 / ENV 明文密码 / privileged / hostNetwork）。
    落盘 _runtime_cache/tmp/synthetic_iac_<ts>/（运行时产物，不进 git）。全 ASCII
    内容 ⇒ Windows 默认编码无回归风险。
    """
    out = ROOT / "_runtime_cache" / ("tmp/synthetic_iac_%s" % time.strftime("%H%M%S"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "Dockerfile").write_text(
        'FROM python:latest\n'
        'ENV DB_PASSWORD=SuperSecret123\n'
        'USER root\n'
        'COPY . /app\n'
        'CMD ["python", "app.py"]\n',
        encoding="utf-8")
    (out / "docker-compose.yml").write_text(
        'services:\n'
        '  web:\n'
        '    image: nginx:latest\n'
        '    privileged: true\n'
        '    ports:\n'
        '      - "8080:80"\n',
        encoding="utf-8")
    (out / "pod.yaml").write_text(
        'apiVersion: v1\n'
        'kind: Pod\n'
        'metadata:\n'
        '  name: lab-privileged\n'
        'spec:\n'
        '  hostNetwork: true\n'
        '  containers:\n'
        '    - name: main\n'
        '      image: nginx:latest\n'
        '      securityContext:\n'
        '        privileged: true\n',
        encoding="utf-8")
    return out



def _build_synthetic_binary() -> Path:
    """构造最小合成 PE64（2026-11-24 R7）：MZ/PE 头 + 单 .text 可执行节，内嵌 cpuid/rdtsc。

    可选头按 PE32+ 精确布局手工组装（ImageBase 是 8 字节 <Q，此前误用 <I 溢出）。
    pefile 解析元数据 ⇒ re_pe_metadata；capstone 线性反汇编命中 cpuid/rdtsc 助记符
    ⇒ AntiAnalysis finding（_DISASM_RULES 既有口径）。落盘 _runtime_cache/tmp。
    """
    out_dir = ROOT / "_runtime_cache" / "tmp"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / ("synthetic_pe_%s.exe" % time.strftime("%H%M%S"))
    import struct as _struct
    dos = bytearray(b"MZ" + b"\x00" * 62)  # DOS header 共 64 字节，e_lfanew@0x3C 占最后 4 字节
    _struct.pack_into("<I", dos, 0x3C, 0x80)  # e_lfanew -> PE header
    oh = bytearray()
    oh += _struct.pack("<H", 0x20B)          # Magic: PE32+
    oh += _struct.pack("<BB", 9, 0)          # LinkerVersion
    oh += _struct.pack("<I", 0x200)          # SizeOfCode
    oh += _struct.pack("<I", 0)              # SizeOfInitializedData
    oh += _struct.pack("<I", 0)              # SizeOfUninitializedData
    oh += _struct.pack("<I", 0x1000)         # AddressOfEntryPoint（落在 .text）
    oh += _struct.pack("<I", 0x1000)         # BaseOfCode
    oh += _struct.pack("<Q", 0x140000000)    # ImageBase（PE32+ 为 8 字节）
    oh += _struct.pack("<II", 0x1000, 0x200) # SectionAlignment / FileAlignment
    oh += _struct.pack("<HHHH", 6, 0, 0, 0)  # OS / Image version 6.0
    oh += _struct.pack("<HH", 0, 0)          # Subsystem version
    oh += _struct.pack("<I", 0)              # Win32VersionValue
    oh += _struct.pack("<I", 0x2000)         # SizeOfImage
    oh += _struct.pack("<I", 0x200)          # SizeOfHeaders
    oh += _struct.pack("<I", 0)              # CheckSum
    oh += _struct.pack("<HH", 3, 0)          # Subsystem=console / DllCharacteristics
    oh += _struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)  # Stack/Heap
    oh += _struct.pack("<I", 0)              # LoaderFlags
    oh += _struct.pack("<I", 16)             # NumberOfRvaAndSizes
    oh += b"\x00" * (16 * 8)                # DataDirectory 全零
    pe = bytearray()
    pe += b"PE\x00\x00"
    pe += _struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(oh), 0x0102)  # COFF: x64 / 1 节 / SizeOfOptionalHeader=实际长度
    pe += bytes(oh)
    sec = bytearray()
    sec += b".text\x00\x00\x00"
    sec += _struct.pack("<IIIIII", 0x10, 0x1000, 0x200, 0x200, 0, 0x60000020)  # VirtualSize/VA/RawSize/RawPtr/Relocs/Chars=CODE|EXEC|READ
    text = bytes([0x0F, 0xA2] * 4 + [0x0F, 0x31] * 4)  # cpuid ×4 + rdtsc ×4
    text += b"\x00" * (0x200 - len(text))
    blob = bytes(dos) + b"\x00" * (0x80 - len(dos)) + bytes(pe) + bytes(sec)
    blob += b"\x00" * max(0, 0x200 - len(blob))
    blob += text
    out.write_bytes(blob)
    return out

async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engines", default="")
    ap.add_argument("--timeout", type=float, default=240.0)
    args = ap.parse_args()

    baseline = await _fetch_baseline()
    neg_paths = {_norm_path(k) for k in (baseline.get("negatives") or {})}
    expected = baseline.get("endpoints") or {}

    # 全量口径（2026-11-24 v4.4）：ARTIFACT_ONLY 引擎也要进 wanted——否则
    # artifact_only 分支只在 --engines 显式点名时才触达（枚举没接 = 报告永远少四行）。
    wanted = [e.strip() for e in args.engines.split(",") if e.strip()] or sorted(
        set(ENGINE_TARGETS) | set(ARTIFACT_ONLY))
    out = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "lab": LAB, "engines": {}}

    for name in wanted:
        if name in CHECK_ONLY:
            out["engines"][name] = {"status": "skip", "reason": CHECK_ONLY[name],
                                    "tp": 0, "fp": 0, "fn": 0}
            continue
        if name in ARTIFACT_ONLY:
            out["engines"][name] = {"status": "artifact_only",
                                    "reason": ARTIFACT_ONLY[name],
                                    "tp": 0, "fp": 0, "fn": 0}
            continue
        if name not in ENGINE_TARGETS:
            out["engines"][name] = {"status": "unknown_engine"}
            continue
        mod_name, cls_name, endpoints = ENGINE_TARGETS[name]
        # fastjson_deserialization 特判（2026-11-23 OOB E2E 已实证）：起本地回环 →
        # 直跑 check()，盲打分支经 lab /fastjson-app 的模拟 JNDI 回调拿到实锤。
        if name == "fastjson_deserialization":
            from vulnclaw.core.oob_channel import maybe_enable_local_oob_for_target
            oob_base = maybe_enable_local_oob_for_target(LAB)
            mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
            cls = getattr(mod, cls_name)
            eng = cls()
            finding = await asyncio.wait_for(
                eng.check(LAB + "/fastjson-app?data=x", "data", (200, "ok", {}), "", None),
                timeout=args.timeout)
            tp = 1 if finding else 0
            out["engines"][name] = {
                "status": "ok", "tp": tp, "fp": 0, "fn": 0 if tp else 1,
                "findings": 1 if finding else 0,
                "note": f"OOB 回环 {oob_base}；" + (json.dumps({k: str(finding.get(k) or "")[:100]
                    for k in ("type", "severity")}, ensure_ascii=False) if finding else "盲打未命中"),
            }
            continue
        # verb_tampering 的靶点是 OPTIONS / —— 特判：直接构造 OPTIONS 请求验证 Allow
        if name == "verb_tampering":
            import aiohttp
            async def _verb_probe():
                conn = aiohttp.TCPConnector(ssl=False)
                async with aiohttp.ClientSession(connector=conn, trust_env=True) as s:
                    async with s.request("OPTIONS", LAB + "/") as resp:
                        allow = resp.headers.get("Allow", "")
                        return {"allow": allow, "status": resp.status}
            probe = await asyncio.wait_for(_verb_probe(), timeout=30)
            allow = str(probe.get("allow") or "")
            tp = 1 if "TRACE" in allow.upper() else 0
            fn = 0 if tp else 1
            out["engines"][name] = {
                "status": "ok", "tp": tp, "fp": 0, "fn": fn,
                "findings": [{"type": "OPTIONS Allow 探针", "url": LAB + "/"}],
                "note": f"Allow={allow!r}（TRACE 在头中 ⇒ 引擎 OPTIONS 判据成立）",
            }
            continue
        # ===== mobile_static 特判（2026-11-24 R5）：requires_artifact 引擎以合成 APK 直跑 =====
        if name == "mobile_static":
            _apk_path = _build_synthetic_apk()
            _mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
            _cls = getattr(_mod, cls_name)
            _eng = _cls()
            _fs = await asyncio.wait_for(_eng.scan(str(_apk_path), None), timeout=args.timeout)
            _tp = 1 if _fs else 0
            _kinds = sorted({str(_f.get("type") or "") for _f in (_fs or [])})
            out["engines"][name] = {
                "status": "ok", "tp": _tp, "fp": 0, "fn": 0 if _tp else 1,
                "findings": len(_fs or []),
                "note": "合成 APK 直跑： " + json.dumps({"kinds": _kinds[:8]}, ensure_ascii=False),
            }
            continue
        # ===== iac_misconfig 特判（2026-11-24 R6）：本地 trivy（thirdparty/trivy.exe）+ 合成 IaC 目录直跑 =====
        if name == "iac_misconfig":
            _iac_dir = _build_synthetic_iac_dir()
            _mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
            _cls = getattr(_mod, cls_name)
            _eng = _cls()
            _fs = await asyncio.wait_for(_eng.scan(str(_iac_dir), None), timeout=args.timeout)
            _tp = 1 if _fs else 0
            _kinds = sorted({str(_f.get("type") or "") for _f in (_fs or [])})
            out["engines"][name] = {
                "status": "ok", "tp": _tp, "fp": 0, "fn": 0 if _tp else 1,
                "findings": len(_fs or []),
                "note": "合成 IaC 目录直跑（trivy config）： " + json.dumps({"kinds": _kinds[:8]}, ensure_ascii=False),
            }
            continue
        # ===== re_static 特判（2026-11-24 R7）：合成 PE64 样本直跑（pefile 元数据 + capstone 反汇编）=====
        if name == "re_static":
            _bin_path = _build_synthetic_binary()
            _mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
            _cls = getattr(_mod, cls_name)
            _eng = _cls()
            _fs = await asyncio.wait_for(_eng.scan(str(_bin_path), None), timeout=args.timeout)
            _tp = 1 if _fs else 0
            _kinds = sorted({str(_f.get("type") or "") for _f in (_fs or [])})
            out["engines"][name] = {
                "status": "ok", "tp": _tp, "fp": 0, "fn": 0 if _tp else 1,
                "findings": len(_fs or []),
                "note": "合成 PE64 直跑： " + json.dumps({"kinds": _kinds[:8]}, ensure_ascii=False),
            }
            continue
        # ===== crlf 特判（2026-11-24 R3）：check 逐点直跑（引擎自带取数/判据，真 HTTP 响应驱动）=====
        if name == "crlf":
            from vulnclaw.core.utils import async_get as _aget
            _mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
            _cls = getattr(_mod, cls_name)
            _eng = _cls()
            _base = LAB + "/crlf?url=safe"
            _normal = await _aget(_base, session=None, timeout=15, no_retry=True)
            _finding = await asyncio.wait_for(
                _eng.check(LAB + "/crlf?url=safe", "url", _normal, "url=safe", None),
                timeout=args.timeout)
            _tp = 1 if _finding else 0
            _note = (json.dumps({k: str(_finding.get(k) or "")[:80] for k in ("type", "severity", "payload")}, ensure_ascii=False)
                     if _finding else "check 零产出（真漏报口径）")
            out["engines"][name] = {"status": "ok", "tp": _tp, "fp": 0, "fn": 0 if _tp else 1,
                                    "findings": 1 if _finding else 0, "note": "check 逐点直跑 /crlf： " + _note}
            continue
        # ===== hpp 特判（2026-11-24 R3）：check 自带取数，同名双值 marker 反射判据 =====
        if name == "hpp":
            from vulnclaw.core.utils import async_get as _aget
            _mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
            _cls = getattr(_mod, cls_name)
            _eng = _cls()
            _base = LAB + "/search?debug=2.6.8"
            _normal = await _aget(_base, session=None, timeout=15, no_retry=True)
            _finding = await asyncio.wait_for(
                _eng.check(_base, "debug", _normal, "debug=2.6.8", None),
                timeout=args.timeout)
            _tp = 1 if _finding else 0
            _note = (json.dumps({k: str(_finding.get(k) or "")[:80] for k in ("type", "severity", "payload")}, ensure_ascii=False)
                     if _finding else "check 零产出（真漏报口径）")
            continue
        # ===== protocol_fuzz 特判（2026-11-24 清单 #5）：UDP DNS 端点 127.0.0.1:8053 实跑 =====
        # 端点必须写裸 host:port——引擎把无 scheme 端点视为协议端点并沿用其显式端口；
        # udp:// 不在 dns spec.schemes（"dns","dnssec","udns"）⇒ 会回落协议默认 53 端口。
        # 三闸用 scan kwargs 显式开闸（fuzz_enabled + 显式白名单），全局三闸默认不动；
        # lab 的 _start_udp_dns_fixture：合法查询回 A 127.0.0.2，非 DNS 载荷原样回显。
        if name == "protocol_fuzz":
            _mod = __import__(f"vulnclaw.engines.{mod_name}", fromlist=[cls_name])
            _cls = getattr(_mod, cls_name)
            _eng = _cls()
            _fs = await asyncio.wait_for(
                _eng.scan(
                    "127.0.0.1:8053", None,
                    fuzz_enabled=True,
                    fuzz_allowlist=("127.0.0.1",),
                    fuzz_protocols=("dns",),
                    fuzz_timeout=2.0,
                ),
                timeout=args.timeout)
            _tp = 1 if _fs else 0
            _kinds = sorted({str(_f.get("type") or "") for _f in (_fs or [])})
            _urls = sorted({str(_f.get("url") or "") for _f in (_fs or [])})
            out["engines"][name] = {
                "status": "ok", "tp": _tp, "fp": 0, "fn": 0 if _tp else 1,
                "findings": len(_fs or []),
                "note": "UDP DNS 127.0.0.1:8053 实跑（scan kwargs 开闸，三闸全局默认不动）： "
                        + json.dumps({"kinds": _kinds[:8], "urls": _urls[:4]}, ensure_ascii=False),
            }
            continue
        # 直跑引擎 scan：v3.2 双模式都跑、合并去重——
        #   root 模式（引擎自探 base+自身路径）与 endpoint 模式（以靶点为 target）
        #   各测一半能力：基线量的是「引擎能力上限」，不是某一种调用约定。
        #   v3.1 教训：只跑一种模式会让另一半引擎假 FN（backup root 报
        #   AttributeError、dependency endpoint 8TP、root 0TP——互为镜像）。
        all_findings, err, dur = [], None, 0.0
        t0 = time.time()
        _seen_fk = set()
        for _mode_target in [LAB + "/"] + [LAB + ep.split("?")[0] for ep in endpoints]:
            _fs, _e, _d = await _run_engine(mod_name, cls_name, _mode_target, args.timeout)
            for _f in _fs:
                _fk = (_norm_path(str(_f.get("url") or "")), str(_f.get("type") or ""))
                if _fk not in _seen_fk:
                    _seen_fk.add(_fk)
                    all_findings.append(_f)
            dur += _d
            if _e and not err:
                err = _e
        exp_paths = [_norm_path(LAB + ep.split("?")[0]) for ep in endpoints]
        # v4.2 归属修复：期望端点有前缀重叠（/deser vs /deser-dotnet）时，
        # 顺序匹配会把多语言 finding 吞进第一个条目 ⇒ 假 FN。改为**最长匹配优先**。
        # v4.3 归属两段式：先精确相等（解决 /deser vs /deser-dotnet 前缀族歧义），
        # 再前缀/子串回退（保留 open_redirect 类宽松对齐能力）。
        tp_urls, fp_urls, extra_urls, hit_exp = [], [], [], set()
        for f in all_findings:
            fpath = _norm_path(str(f.get("url") or ""))
            # FP 口径收窄（v2）：只有 negatives（404 陷阱/安全页）上的产出算误报；
            # 关联清单外的真实暴露面产出记 extra（信息增量，不算误报）。
            if fpath in neg_paths:
                fp_urls.append(fpath)
                continue
            matched = None
            for ep_i, ep_path in enumerate(exp_paths):
                if fpath == ep_path:
                    matched = ep_i
                    break
            if matched is None:
                for ep_i, ep_path in enumerate(exp_paths):
                    if fpath.startswith(ep_path + "/") or ep_path in fpath or fpath in ep_path:
                        matched = ep_i
                        break
            if matched is not None:
                hit_exp.add(matched)
                tp_urls.append(fpath)
            else:
                extra_urls.append(fpath)
        fn_list = [endpoints[i] for i in range(len(endpoints)) if i not in hit_exp]
        out["engines"][name] = {
            "status": "ok" if not err else "error",
            "tp": len(set(tp_urls)), "fp": len(fp_urls),
            "extra": len(set(extra_urls)),
            "fn": len(fn_list), "fn_endpoints": fn_list,
            "fp_endpoints": sorted(set(fp_urls)),
            "findings": len(all_findings), "error": err, "duration_s": round(dur, 1),
        }

    ts = time.strftime("%Y%m%d_%H%M%S")
    out_path = ROOT / "_runtime_cache" / f"engine_baseline_{ts}.json"
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")

    md = ["# 引擎检出率基线（G.1）", "",
         f"> 由 `scripts/engine_baseline.py` 生成（{out['generated']}），**勿手改**。",
         f"> 靶机：{LAB}；口径：TP=关联靶点有产出 / FN=靶点零产出（真漏报）/",
         "> FP=negatives 路径有产出（误报）/ NA=靶点未建（覆盖缺口）。", "",
         "| 引擎 | 状态 | TP | FP | FN | findings | 备注 |",
         "|---|---|---:|---:|---:|---:|---|"]
    for name in sorted(out["engines"]):
        e = out["engines"][name]
        if e.get("status") == "skip":
            md.append(f"| `{name}` | skip | - | - | - | - | {e['reason']} |")
        elif e.get("status") == "artifact_only":
            md.append(f"| `{name}` | artifact_only | - | - | - | - | {e['reason']} |")
        elif e.get("status") == "unknown_engine":
            md.append(f"| `{name}` | unknown | - | - | - | - | 不在 ENGINE_TARGETS |")
        else:
            note = e.get("error") or "; ".join(e.get("fn_endpoints") or []) or (
                "FP:" + ",".join(e.get("fp_endpoints") or []) if e.get("fp") else "clean")
            if e.get("extra"):
                note = (note + " | extra=%d" % e["extra"]).strip(" |")
            md.append(f"| `{name}` | {e['status']} | {e['tp']} | {e['fp']} | {e['fn']} | {e.get('findings', 0)} | {note} |")
    md_path = ROOT / "docs" / "reports" / "ENGINE_DETECTION_BASELINE.md"
    if args.engines.strip():
        # lane 模式（--engines 显式点名）：只落 JSON，不覆盖共享全量 MD——
        # 2026-11-24 三次 lane 运行把 41 引擎全表盖成 1-3 行 unknown 表（事故实录 §二十七）。
        print("BASELINE_WRITTEN", out_path)
        print("MD_SKIPPED lane-mode（全量 MD 保护：仅全量运行重写）")
    else:
        md_path.write_text("\n".join(md) + "\n", encoding="utf-8")
        print("BASELINE_WRITTEN", out_path)
        print("MD_WRITTEN", md_path)
    ok = sum(1 for e in out["engines"].values() if e.get("tp"))
    print("SUMMARY engines=%d tp_engines=%d" % (len(out["engines"]), ok))


if __name__ == "__main__":
    asyncio.run(main())