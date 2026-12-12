#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# Licensed under GNU Affero General Public License v3.0 or later.

"""VULNCLAW 待审台账自动分诊（R13-②）。

扫描器把「需要人工复核」的条目落盘成 _runtime_cache/reports/needs_review_*.jsonl，
每行一个 JSON 对象（review_id / type / source / evidence / reproduce_cmd / extra…）。
本脚本按**显式规则表**把它们分诊为两类，让人工只花精力在真正需要上下文判断的条目上：

  A 类 verdict=auto        指纹可复现：可自动复探并定级
      - solr_admin_unauth        Solr Admin 未授权访问      → High
      - solr_info_leak           Solr 版本/系统信息泄露     → Low（收敛）
      - solr_panel_exposure      Nuclei: Solr 面板暴露      → Info
      - missing_security_headers Nuclei: 缺 HTTP 安全头     → Info
      - cache_policy_unset       缓存策略未配置             → Info
  B 类 verdict=human_only  依赖上下文，必须人工复核：
      - host_header              Host 头反射/注入           （缓存投毒/劫持链需业务判断）
      - crlf                     CRLF 注入-响应拆分         （引擎常误匹配正常响应头）
      - deep_chimera             deep_chimera 语义回显      （回显点上下文未知）
      - param_explorer           参数探索发现               （业务意义未知）
      - unmatched                未命中规则表 → 保守转人工

用法（仓库根执行）：
  venv/Scripts/python.exe -X utf8 scripts/review_triage.py <needs_review.jsonl>
      [--reprobe] [--out _runtime_cache/.../triage.jsonl]

  --reprobe  默认 off。开启后对 127.0.0.1/localhost 的 A 类条目**实际发 HTTP** 复探：
             指纹命中 → 维持规则定级；复探失败（服务不可达/特征未命中）→ 收敛为
             Info（证据无法当场复现，不凭空升级）。human_only 条目不复探。
  --out FILE 把分诊结果写成 jsonl，每行
             {entry, verdict, rule_id, reason, suggested_severity,
              suggested_action[, reprobe]}。FILE **必须**落在 _runtime_cache/ 下。

stdout 输出结构化摘要：分类计数 + 每条一行 verdict。退出码 0=成功，2=用法/输入错误。
只依赖标准库；不带 --reprobe 时零出网，可离线跑。
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIRNAME = "_runtime_cache"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
PROBE_TIMEOUT = 5.0
PROBE_UA = "vulnclaw-review-triage/1.0 (local triage)"
# 从 url/payload/parameter/reproduce_cmd 里挖第一条 http(s) URL
# （排除引号/尖括号/反斜杠/空白，避免把 curl 引号和 payload 拼进来）。
_URL_RE = re.compile(r"https?://[^\s'\"<>\\)]+", re.IGNORECASE)


# ---- 显式规则表（可审计：每条规则的类、定级、理由、建议动作都在这里） --------
RULES: dict[str, dict[str, str]] = {
    # ---- A 类：指纹可复现（auto） ---------------------------------------
    "solr_admin_unauth": {
        "cls": "auto", "severity": "High",
        "reason": "HTTP 指纹可复现：/solr/admin/cores 返回 200 且含产品 JSON 特征（responseHeader/status）",
        "action": "自动复探确认后定级 High；reproduce_cmd 即最小复现，无需人工再排查",
    },
    "solr_info_leak": {
        "cls": "auto", "severity": "Low",
        "reason": "HTTP 指纹可复现：/solr/admin/info/system 返回 200 且泄露 solr_home/lucene 等系统信息",
        "action": "自动复探确认后收敛为 Low（信息泄露，无直接利用链）；如需更严可人工降为 Info",
    },
    "solr_panel_exposure": {
        "cls": "auto", "severity": "Info",
        "reason": "Nuclei 模板 solr-panel-exposure：管理面板可达性可纯 HTTP 复探",
        "action": "自动复探确认面板可达后保留 Info；未授权 API 风险由 solr_admin_unauth 条目单独定级，避免重复计分",
    },
    "missing_security_headers": {
        "cls": "auto", "severity": "Info",
        "reason": "Nuclei 模板 http-missing-security-headers：响应头缺失可纯 HTTP 复探",
        "action": "自动复探确认缺失后保留 Info（加固建议级）",
    },
    "cache_policy_unset": {
        "cls": "auto", "severity": "Info",
        "reason": "响应头 Cache-Control/Pragma 缺失可直接复探；粗筛置信度低但指纹客观",
        "action": "自动复探确认响应头缺失后保留 Info；若存在可缓存敏感路径再人工升级",
    },
    # ---- B 类：human_only（依赖上下文） ----------------------------------
    "host_header": {
        "cls": "human_only", "severity": "-",
        "reason": "Host 头反射≠漏洞：是否可利用取决于缓存键/密码重置/绝对跳转等业务上下文",
        "action": "人工验证：替换 Host 后观察缓存投毒/重置链接/跳转是否受控（reproduce_cmd 仅含反射证据）",
    },
    "crlf": {
        "cls": "human_only", "severity": "-",
        "reason": "引擎 evidence 命中的是正常响应头（Content-Length），反射≠注入；需人工确认响应是否真实拆分",
        "action": "人工按 reproduce_cmd 复现并检查原始响应头边界（双响应/头注入是否生效）",
    },
    "deep_chimera": {
        "cls": "human_only", "severity": "-",
        "reason": "强语义回显（</script> 等）依赖注入点上下文：位置/编码链/是否可执行均未知",
        "action": "人工核对回显出现在 HTML/JS/属性哪一层，判定注入可达性",
    },
    "param_explorer": {
        "cls": "human_only", "severity": "-",
        "reason": "隐藏参数仅证明存在，业务意义与可利用性未知",
        "action": "人工确认参数用途（如 Login），再决定是否提级或丢弃",
    },
    "unmatched": {
        "cls": "human_only", "severity": "-",
        "reason": "未命中显式规则表 → 保守转人工（宁可多看一眼，不自动定级）",
        "action": "人工补齐最小复现后，把该类型回填进本脚本规则表（保持规则表显式可审计）",
    },
}


def classify(entry: dict) -> dict:
    """按显式规则表分诊单条目。B 类规则先判（歧义时保守转人工）。"""
    t = str(entry.get("type", ""))
    tl = t.lower()
    src = str(entry.get("source", "")).lower()
    ev = str(entry.get("evidence", "")).lower()
    method = str(entry.get("method", "")).lower()

    if "host 头" in tl:
        rule = "host_header"
    elif "crlf" in tl:
        rule = "crlf"
    elif "deep_chimera" in tl or "deep_chimera" in src:
        rule = "deep_chimera"
    elif "参数探索" in t or "param_explorer" in method or "param_explorer" in src:
        rule = "param_explorer"
    elif "solr admin" in tl and "未授权" in t:
        rule = "solr_admin_unauth"
    elif "solr" in tl and "版本/系统信息泄露" in t:
        rule = "solr_info_leak"
    elif src == "nuclei" and "solr-panel-exposure" in ev:
        rule = "solr_panel_exposure"
    elif src == "nuclei" and "http-missing-security-headers" in ev:
        rule = "missing_security_headers"
    elif "缓存策略" in t or src == "cache_poison":
        rule = "cache_policy_unset"
    else:
        rule = "unmatched"

    meta = RULES[rule]
    return {
        "cls": meta["cls"],
        "rule_id": rule,
        "reason": meta["reason"],
        "suggested_action": meta["action"],
        "suggested_severity": meta["severity"],
    }


# ---- 复探（--reprobe）--------------------------------------------------------
def _first_url(entry: dict) -> str | None:
    for key in ("url", "payload", "parameter", "reproduce_cmd"):
        v = entry.get(key)
        if isinstance(v, str):
            m = _URL_RE.search(v)
            if m:
                return m.group(0)
    return None


def _origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme + "://" + parts.netloc


def _http_get(url, timeout=PROBE_TIMEOUT):
    """本地复探专用 GET：显式禁代理（仓库惯例），只取前 64KB 判指纹。
    返回 (status|None, body_bytes, headers_dict, err_str)。"""
    req = urllib.request.Request(
        url, headers={"User-Agent": PROBE_UA, "Connection": "close"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(65536) or b""
            headers = {}
            if resp.headers is not None:
                for k, v in resp.headers.items():
                    headers[k.lower()] = v
            return resp.status, body, headers, ""
    except urllib.error.HTTPError as exc:
        return exc.code, b"", {}, "HTTP " + str(exc.code)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, b"", {}, str(exc)


def _p_solr_admin(entry, base, origin):
    if "/solr/admin/cores" in base:
        url = base
    else:
        url = origin + "/solr/admin/cores?indexInfo=false&wt=json"
    status, body, _, err = _http_get(url)
    if status is None:
        return False, "请求失败: " + err + " (" + url + ")"
    hit = b"responseHeader" in body
    ok = status == 200 and hit
    return ok, "HTTP " + str(status) + " / responseHeader " + ("命中" if hit else "未命中") + " (" + url + ")"


def _p_solr_info(entry, base, origin):
    if "/solr/admin/info/system" in base:
        url = base
    else:
        url = origin + "/solr/admin/info/system?wt=json"
    status, body, _, err = _http_get(url)
    if status is None:
        return False, "请求失败: " + err + " (" + url + ")"
    hit = b"solr_home" in body or b"lucene" in body
    ok = status == 200 and hit
    return ok, "HTTP " + str(status) + " / 系统信息字段 " + ("命中" if hit else "未命中") + " (" + url + ")"


def _p_solr_panel(entry, base, origin):
    url = origin + "/solr/"
    status, body, _, err = _http_get(url)
    if status is None:
        return False, "请求失败: " + err + " (" + url + ")"
    ok = status == 200 and b"solr admin" in body.lower()
    return ok, "HTTP " + str(status) + " / 面板标记 " + ("命中" if ok else "未命中") + " (" + url + ")"


_SEC_HEADERS = ("x-frame-options", "content-security-policy",
                "x-content-type-options")


def _p_missing_sec_headers(entry, base, origin):
    status, _, headers, err = _http_get(origin + "/")
    if status is None:
        return False, "请求失败: " + err + " (" + origin + "/)"
    missing = [h for h in _SEC_HEADERS if h not in headers]
    ok = status == 200 and len(missing) == len(_SEC_HEADERS)
    return ok, "HTTP " + str(status) + " / 缺失安全头 " + str(len(missing)) + "/" + str(len(_SEC_HEADERS))


def _p_cache_unset(entry, base, origin):
    status, _, headers, err = _http_get(origin + "/")
    if status is None:
        return False, "请求失败: " + err + " (" + origin + "/)"
    ok = status == 200 and "cache-control" not in headers and "pragma" not in headers
    has_cc = "cache-control" in headers
    has_pg = "pragma" in headers
    return ok, "HTTP " + str(status) + " / Cache-Control=" + ("有" if has_cc else "无") + " Pragma=" + ("有" if has_pg else "无")


PROBES: dict[str, object] = {
    "solr_admin_unauth": _p_solr_admin,
    "solr_info_leak": _p_solr_info,
    "solr_panel_exposure": _p_solr_panel,
    "missing_security_headers": _p_missing_sec_headers,
    "cache_policy_unset": _p_cache_unset,
}


def reprobe_entry(entry: dict, tri: dict) -> dict:
    """对 A 类本地条目实际发 HTTP 复探。失败/未命中 → 收敛 Info。"""
    base = _first_url(entry)
    if not base:
        return {"skipped": True, "detail": "条目无 URL 字段，无法复探"}
    host = (urllib.parse.urlsplit(base).hostname or "").lower()
    if host not in LOCAL_HOSTS:
        return {"skipped": True,
                "detail": "非本地条目（host=" + host + "），--reprobe 仅处理 127.0.0.1/localhost"}
    probe = PROBES.get(tri["rule_id"])
    if probe is None:
        return {"skipped": True, "detail": "规则 " + tri["rule_id"] + " 无复探探针"}
    ok, detail = probe(entry, base, _origin(base))
    return {
        "skipped": False,
        "ok": ok,
        "detail": detail,
        "severity_final": tri["suggested_severity"] if ok else "Info",
    }


# ---- IO ---------------------------------------------------------------------
def load_entries(path: Path):
    """逐行读 jsonl；坏行跳过并留原因，绝不中断整批分诊。"""
    entries: list[dict] = []
    skipped: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                skipped.append("行" + str(lineno) + ": JSON 解析失败（" + exc.msg + "）")
                continue
            if isinstance(obj, dict):
                entries.append(obj)
            else:
                skipped.append("行" + str(lineno) + ": 非 JSON 对象（" + type(obj).__name__ + "）")
    return entries, skipped


def validate_out_path(raw: str, root: Path = ROOT) -> Path:
    """--out 必须落在 _runtime_cache/ 下（铁律：运行时产物不进仓库结构）。"""
    runtime = (root / RUNTIME_DIRNAME).resolve()
    p = Path(raw).resolve()
    try:
        p.relative_to(runtime)
    except ValueError:
        print("[FAIL] --out 必须落在 " + str(runtime) + " 下，拿到: " + str(p), file=sys.stderr)
        raise SystemExit(2)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


class _UsageError(Exception):
    pass


_USAGE = (
    "用法: venv/Scripts/python.exe -X utf8 scripts/review_triage.py <needs_review.jsonl> [--reprobe] [--out FILE]\n"
    "  <needs_review.jsonl>  待审台账（_runtime_cache/reports/needs_review_*.jsonl）\n"
    "  --reprobe             对 127.0.0.1/localhost 的 A 类条目实际发 HTTP 复探后再定级（默认 off）\n"
    "  --out FILE            分诊结果写 jsonl；FILE 必须落在 _runtime_cache/ 下\n"
)


def _parse_args(argv: list[str]):
    positional: list[str] = []
    reprobe = False
    out: str | None = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--reprobe":
            reprobe = True
        elif a == "--out":
            i += 1
            if i >= len(argv):
                raise _UsageError("--out 缺少文件参数")
            out = argv[i]
        elif a.startswith("--out="):
            out = a.split("=", 1)[1]
        elif a in ("-h", "--help"):
            print(_USAGE)
            raise SystemExit(0)
        elif a.startswith("--"):
            raise _UsageError("未知参数: " + a)
        else:
            positional.append(a)
        i += 1
    if len(positional) != 1:
        raise _UsageError("需要且只需要一个输入 jsonl 路径")
    return Path(positional[0]), reprobe, out


def _force_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # pragma: no cover - 重定向/老终端时尽力而为
            pass


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    _force_utf8_streams()
    if argv is None:
        argv = sys.argv[1:]
    try:
        jsonl_path, reprobe, out_raw = _parse_args(argv)
    except _UsageError as exc:
        print("[FAIL] " + str(exc))
        print(_USAGE)
        return 2
    if not jsonl_path.exists():
        print("[FAIL] 输入不存在: " + str(jsonl_path))
        return 2

    entries, skipped = load_entries(jsonl_path)
    results: list[dict] = []
    stats = {"probed": 0, "ok": 0, "fail": 0, "skip": 0}
    for entry in entries:
        tri = classify(entry)
        rec = {
            "entry": entry,
            "verdict": tri["cls"],
            "rule_id": tri["rule_id"],
            "reason": tri["reason"],
            "suggested_severity": tri["suggested_severity"],
            "suggested_action": tri["suggested_action"],
        }
        if reprobe:
            if tri["cls"] == "auto":
                rp = reprobe_entry(entry, tri)
                if rp.get("skipped"):
                    stats["skip"] += 1
                else:
                    stats["probed"] += 1
                    stats["ok" if rp["ok"] else "fail"] += 1
            else:
                rp = {"skipped": True, "detail": "human_only 条目不自动复探"}
                stats["skip"] += 1
            rec["reprobe"] = rp
        results.append(rec)

    if out_raw:
        out_path = validate_out_path(out_raw, root=root)
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            for rec in results:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # ---- 结构化摘要 ----
    auto_n = sum(1 for r in results if r["verdict"] == "auto")
    human_n = len(results) - auto_n
    print("== review_triage 分诊摘要 ==")
    print("输入: " + jsonl_path.name + "（有效 " + str(len(entries)) + " 条；跳过坏行 " + str(len(skipped)) + "）")
    print("A 类 auto: " + str(auto_n) + " | B 类 human_only: " + str(human_n))
    if reprobe:
        print("--reprobe: ON | 实探 " + str(stats["probed"]) + " 确认 " + str(stats["ok"])
              + " 失败 " + str(stats["fail"]) + " 跳过 " + str(stats["skip"]))
    else:
        print("--reprobe: OFF（开启后对本地 A 类条目实际 HTTP 复探）")
    print("-" * 72)
    for i, rec in enumerate(results, 1):
        entry = rec["entry"]
        rid = str(entry.get("review_id") or ("row" + str(i)))
        sev = rec["suggested_severity"]
        rp = rec.get("reprobe")
        if reprobe and isinstance(rp, dict) and not rp.get("skipped"):
            sev = rp["severity_final"]
        etype = str(entry.get("type", ""))[:42]
        print(rid + " | " + rec["verdict"] + " | " + sev + " | "
              + rec["rule_id"] + " | " + etype)
    for s in skipped[:5]:
        print("[WARN] " + s)
    if out_raw:
        print("输出: " + str(out_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
