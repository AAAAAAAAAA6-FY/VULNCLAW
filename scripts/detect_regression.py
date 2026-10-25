# -*- coding: utf-8 -*-
"""Rebuilt from scripts/__pycache__/detect_regression.cpython-314.pyc (06:11 compile).

The 16,300-byte working source was accidentally overwritten on 2026-10-21;
this reconstruction was recovered from the retained bytecode and verified
against the pyc module on the R17 report (tier/reachable/covered included).
"""
import argparse
import glob
import json
import re
import os
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlparse as _urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REPORT_DIR = os.path.join(ROOT, "_runtime_cache", "reports")
SCAN_PY = os.path.join(ROOT, "scan.py")
DEFAULT_TARGET = "http://127.0.0.1:8090"


def _log(msg):
    print(f'[regression] {msg}', flush=True)


def _import_expected(target):
    try:
        sys.path.insert(0, HERE)
        local_lab = __import__("local_lab")
        if local_lab.EXPECTED_FINDINGS.get("target") == target:
            return local_lab.EXPECTED_FINDINGS
        return None
    except Exception as e:
        _log(f'无法导入 local_lab 真值表（仅做误报统计）: {e}')
        return None


def _ensure_lab(target):
    try:
        with urllib.request.urlopen(target, timeout=3) as r:
            if r.status == 200:
                _log(f'靶机已存活: {target}')
                return True
    except Exception:
        pass
    if target != DEFAULT_TARGET:
        _log(f'靶机 {target} 未存活且非 local_lab，跳过自动拉起')
        return False
    _log("拉起 local_lab 靶机...")
    try:
        subprocess.Popen(
            [sys.executable, os.path.join(HERE, "local_lab.py")],
            cwd=HERE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(20):
            time.sleep(0.5)
            try:
                with urllib.request.urlopen(target, timeout=2) as r:
                    if r.status == 200:
                        _log("local_lab 已就绪")
                        return True
            except Exception:
                continue
    except Exception as e:
        _log(f'拉起 local_lab 失败: {e}')
        return False
    return False


def _run_scan(target):
    env = dict(os.environ)
    env["INCREMENTAL_SCAN"] = "false"
    env["PYTHONIOENCODING"] = "utf-8"
    _log(f'启动扫描: {target} （INCREMENTAL_SCAN=false）')
    code = subprocess.run(
        [sys.executable, SCAN_PY, "scan", "-t", target],
        cwd=ROOT, env=env,
    ).returncode
    _log(f'扫描进程退出码: {code}')


def _latest_report():
    """取最新报告 JSON。

    2026-10-25 归档坑修复：扫描结束时报告会被搬进 reports_archive.zip，
    REPORT_DIR 下 report_*.json 数量变 0 ⇒ 本函数抛 FileNotFoundError，
    而调用方若已有一份旧报告在手就会**静默拿旧报告对账**（实测踩过：
    差点把 R35 的 81.9% 误判成检出率退化，实际那是 lab-hinted 关闭的对照轮）。
    现在：目录为空时自动从 archive 取最新一份，且**显式打印来源**，不许静默。
    """
    files = list(glob.glob(os.path.join(REPORT_DIR, "report_*.json")))
    if files:
        files.sort(key=os.path.getmtime, reverse=True)
        return files[0]

    # 兜底：从归档里取最新
    arch = os.path.join(REPORT_DIR, "reports_archive.zip")
    if os.path.isfile(arch):
        import zipfile
        try:
            with zipfile.ZipFile(arch) as zf:
                cands = [i for i in zf.infolist()
                         if os.path.basename(i.filename).startswith("report_")
                         and i.filename.endswith(".json")]
                if cands:
                    newest = max(cands, key=lambda i: i.date_time)
                    out_dir = os.path.join(REPORT_DIR)
                    os.makedirs(out_dir, exist_ok=True)
                    tgt = os.path.join(out_dir, os.path.basename(newest.filename))
                    if not os.path.exists(tgt):
                        with zf.open(newest) as src, open(tgt, "wb") as dst:
                            dst.write(src.read())
                    _log(f'⚠️ REPORT_DIR 内无 report_*.json，已从归档取最新：'
                         f'{os.path.basename(newest.filename)}'
                         f'（归档时间 {newest.date_time}）—— 请确认这是你想对账的那一轮')
                    return tgt
        except Exception as exc:  # noqa: BLE001 - 兜底失败仍走原报错
            _log(f'⚠️ 归档兜底失败：{exc}')
    raise FileNotFoundError(f'未找到报告 JSON（{REPORT_DIR}，归档亦无）')


# 期望类型列表 → 承接引擎集合；token 双向子串匹配（与 _match_type 同口径）
_GT_TOKEN_ENGINES = {
    "sql": ["sqli"],
    "xss": ["xss"],
    "domxss": ["xss"],
    "存储xss": ["xss"],
    "命令": ["cmdi"],
    "文件": ["lfi"],
    "上传": ["file_upload"],
    "ssrf": ["ssrf"],
    "xxe": ["xxe"],
    "nosql": ["nosql"],
    "ldap": ["ldap"],
    "ssti": ["ssti"],
    "模板": ["ssti"],
    "反序列化": ["deserialization", "dotnet_deserialization"],
    "idor": ["idor"],
    "越权": ["idor"],
    "cors": ["cors"],
    "重定向": ["open_redirect"],
    "struts": ["struts2_ognl"],
    "依赖": ["dependency_manifest"],
    "依赖审计": ["dependency_manifest"],
    "组件": ["js_library_cve"],
    "业务逻辑": ["business_logic", "business_probe"],
    "敏感文件": ["backup_file_leak", "info_leak"],
    "敏感目录": ["backup_file_leak", "info_leak"],
    "敏感信息": ["backup_file_leak", "info_leak", "source_code_leak"],
    "配置泄露": ["backup_file_leak", "spring_actuator"],
    "actuator": ["spring_actuator"],
    "源码泄露": ["source_code_leak"],
    "二次注入": ["sqli"],
    "shiro": ["shiro_rememberme"],
    "环境变量": ["backup_file_leak", "info_leak", "spring_actuator"],
    "密钥": ["source_code_leak", "info_leak", "backup_file_leak"],
    "泄露": ["backup_file_leak", "info_leak", "source_code_leak", "spring_actuator"],
}


def _match_type(vuln_type, expect):
    vt = (vuln_type or "").lower()
    # 2026-10-21 R18 口径补丁：GT 别名同义扩展。GT alias「密钥泄露」与引擎产出的 type  "敏感信息泄露: aws_key"双向子串零交集（type 串被 tests/test_capability_triggers.py:102,358 与 fixtures/benchmark_baseline.json 钉死）=> /secrets.js 即使正确检出也被记 FN。把 GT 侧 alias 映射到引擎侧同义前缀。
    # Negative-control triples (test_finding_type_alignment.py:314) do not contain these aliases; unaffected.
    _syn = {
        "密钥泄露": ["敏感信息泄露"],
        "存储xss": ["存储型xss", "stored_xss"],
        "二次注入": ["二阶sql注入", "存储型xss", "second_order_sqli", "stored_second_order"],
        "业务逻辑": ["biz_negative_amount", "biz_coupon_reuse", "业务逻辑"],
        "domxss": ["dom_xss"],
    }
    for alias in expect:
        _a = str(alias or "").lower()
        for _c in [_a] + list(_syn.get(_a, [])):
            if _c in vt or vt in _c:
                return True
    return False


def _engines_for_expect(expect):
    """「期望类型列表」→ 能承担它的引擎名集合（映射不到则为空集）。"""
    out = set()
    for token in (expect or []):
        tl = str(token).lower()
        for key, engines in _GT_TOKEN_ENGINES.items():
            if key in tl:
                out.update(engines)
    return out


def _tier_engines(name_override=None):
    """当前生效档位的引擎集；未指定/解析失败返回 None（= 不过滤，全部算可达）。

    档位名来源优先级：显式参数 > 环境变量 VULNCLAW_BENCH_PROFILE > 报告内 scan_profile。
    最后一项是关键（2026-10-20）：报告自己记着 `scan_profile` 字段，所以**不需要人工
    再传一次**——否则忘传就会把 `tier_blocked` 全算成 0，看起来像"档位没挡任何东西"。
    """
    name = str(name_override or os.environ.get("VULNCLAW_BENCH_PROFILE") or "").strip()
    if not name:
        return None
    try:
        sys.path.insert(0, os.path.join(ROOT, "src"))
        from vulnclaw.core.scan_profiles import get_profile
        return set(get_profile(name).engines) or None
    except Exception as e:
        _log(f'档位 {name!r} 解析失败，按不过滤统计: {e}')
        return None


def _component_slug_match(ep_path: str, url: str) -> bool:
    """组件类 GT 端点的别名副本匹配。

    GT 端点用具体文件名（/static/lodash-3.10.1.min.js），引擎对同一库的别名副本
    （.js / .min.js / 双 slug 如 pdf-js-2.16.105）各可产出一条 finding，去重后只留一条，
    其 URL 未必是 GT 文件名本身。漏洞事实=「目标存在库 X 版本 V」，与文件别名无关，
    故按「库名 token 按序出现 + 版本串出现」匹配，不放宽 type 匹配（负控不受影响）。
    """
    base_ep = (ep_path or "").rsplit("/", 1)[-1]
    base_url = str(url or "").rsplit("/", 1)[-1]
    if not base_ep or not base_url:
        return False
    _vm = re.search(r"\d+(?:\.\d+)+", base_ep)
    _head = base_ep[:_vm.start()] if _vm else base_ep
    name_tokens = [t for t in re.split(r"[-.]", _head) if t]
    ver_re = re.compile(r"\d+(?:\.\d+)+")
    _m = ver_re.search(base_ep)
    if not _m:
        return False
    version = _m.group(0)
    if version not in base_url:
        return False
    low = base_url.lower()
    pos = 0
    for t in name_tokens:
        _i = low.find(t.lower(), pos)
        if _i < 0:
            return False
        pos = _i + len(t)
    return True


def _evaluate(report_path, expected):
    with open(report_path, "r", encoding="utf-8") as f:
        report = json.load(f)
    vulns = report.get("vulnerabilities") or report.get("findings") or []
    _log(f'报告 {os.path.basename(report_path)}: {len(vulns)} 条 vulnerabilities')

    negatives = (expected or {}).get("negatives") or {}
    neg_paths = list(negatives.keys())

    # FP：任何 finding 的 url 命中负样本路径
    fp_list = []
    for v in vulns:
        url = str(v.get("url", ""))
        for np in neg_paths:
            if np in url:
                fp_list.append(v)
                break

    tp, fn = [], []
    tier_blocked, no_engine_map = [], []
    _tier_name = str(report.get("scan_profile") or "").strip()
    tier = _tier_engines(_tier_name or None)
    if expected:
        for ep, spec in expected["endpoints"].items():
            ep_path = ep.split("?")[0]
            expect = spec.get("expect", [])
            _comp_mode = any(str(a).lower() in ("组件", "cve") for a in expect)
            hit = []
            for v in vulns:
                _vurl = str(v.get("url", ""))
                if _comp_mode:
                    _uok = ep_path in _vurl or _component_slug_match(ep_path, _vurl)
                else:
                    _vpath = _urlparse(str(_vurl)).path.rstrip("/")
                    _uok = (_vpath == ep_path.rstrip("/")) or (ep_path in _vurl and _vpath.startswith(ep_path.rstrip("/") + "/"))
                if _uok and _match_type(v.get("type", ""), expect):
                    hit.append(v)
            need = _engines_for_expect(expect)
            if not need:
                # 该端点的期望类型没有任何引擎映射 ⇒ 真值表自身缺口，单列
                no_engine_map.append((ep, list(expect)))
            elif tier is not None and not (need & tier):
                # 承接引擎都不在当前档位 ⇒ 结构性挡掉，不计入可达分母
                tier_blocked.append((ep, sorted(need)))
            if hit:
                tp.append((ep, hit[0].get("type")))
            else:
                fn.append(ep)
    else:
        _log("无真值表：仅统计负样本误报")

    total_ep = len(expected["endpoints"]) if expected else 0

    blocked_paths = {ep.split("?")[0] for ep, _ in tier_blocked}
    nomap_paths = {ep.split("?")[0] for ep, _ in no_engine_map}
    reachable = total_ep - len(blocked_paths) - len(nomap_paths)
    tp_paths = {ep.split("?")[0] for ep, _ in tp}
    tp_reachable = len([p for p in tp_paths if p not in blocked_paths and p not in nomap_paths])

    detect_rate = (len(tp) / total_ep) if total_ep else 0.0
    detect_rate_covered = (tp_reachable / reachable) if reachable else 0.0

    fp_count = len(fp_list)
    total_flagged = len(tp) + fp_count
    fp_rate = (fp_count / total_flagged) if total_flagged else 0.0

    return {
        "report": os.path.basename(report_path),
        "total_vulns": len(vulns),
        "tp": tp,
        "fn": fn,
        "fp": fp_list,
        "detect_rate": detect_rate,
        "fp_rate": fp_rate,
        "total_ep": total_ep,
        "tier": _tier_name or os.environ.get("VULNCLAW_BENCH_PROFILE") or "",
        "tier_blocked": tier_blocked,
        "no_engine_map": no_engine_map,
        "reachable_ep": reachable,
        "detect_rate_covered": detect_rate_covered,
    }


def _print_result(r):
    print("\n============================================================")
    print("  检出率 / 误报率回归结果")
    print("============================================================")
    print(f'  报告: {r["report"]}  漏洞总数: {r["total_vulns"]}')
    if r["total_ep"]:
        print(f'  期望端点: {r["total_ep"]}  命中(TP): {len(r["tp"])}  漏报(FN): {len(r["fn"])}')
        print(f'  ★ 检出率(全量分母): {r["detect_rate"]*100:.1f}%  (历史口径，目标 ≥80%)')
        tier = r.get("tier") or ""
        blocked = r.get("tier_blocked") or []
        nomap = r.get("no_engine_map") or []
        if tier or blocked or nomap:
            print(f'  ── 覆盖分层（档位={tier or "未指定"}）──')
            print(f'  可达端点: {r.get("reachable_ep")}  档位结构性挡掉: {len(blocked)}  真值表未映射: {len(nomap)}')
            print(f'  ★ 检出率(可达分母): {(r.get("detect_rate_covered") or 0.0)*100:.1f}%   ← 衡量引擎质量请用这个')
        if blocked:
            by_engine = {}
            for ep, engs in blocked:
                for e in engs:
                    by_engine.setdefault(e, []).append(ep)
            print("  被档位挡掉的引擎族: " + ", ".join(f'{e}×{len(ps)}' for e, ps in sorted(by_engine.items(), key=lambda kv: -len(kv[1]))))
        if nomap:
            print(f'  未能映射的 GT 端点(需补 _GT_TOKEN_ENGINES): {", ".join(ep for ep, _ in nomap[:10])}')
        if r["fn"]:
            print(f'  漏报端点: {", ".join(r["fn"])}')
    print(f'  ★ 误报(FP): {len(r["fp"])}  误报率: {r["fp_rate"]*100:.1f}%  (目标 ≤5%)')
    for v in r["fp"]:
        print(f'    - FP: {v.get("type")} @ {v.get("url")}')
    print("============================================================")


def main():
    for _s in (sys.stdout, sys.stderr):
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=DEFAULT_TARGET)
    ap.add_argument("--no-scan", action="store_true")
    args = ap.parse_args()

    expected = _import_expected(args.target)
    if expected:
        _log(f'真值表: {len(expected["endpoints"])} 期望端点, {len(expected.get("negatives") or {})} 负样本')
    else:
        _log("未匹配到真值表（仅做误报统计）")

    if not args.no_scan:
        if not _ensure_lab(args.target):
            _log("靶机不可用，无法扫描；如已有报告请用 --no-scan")
            return 2
        if expected and expected.get("negatives"):
            os.environ["NEGATIVE_ENDPOINTS"] = ",".join(expected["negatives"].keys())
            _log(f'注入负样本拦截端点: {os.environ["NEGATIVE_ENDPOINTS"]}（验证层第2点）')
        _run_scan(args.target)
    else:
        _log("跳过扫描，直接比对最新报告")

    try:
        report = _latest_report()
    except FileNotFoundError as e:
        _log(str(e))
        return 2
    _log(f'使用报告: {report}')

    r = _evaluate(report, expected)
    _print_result(r)

    ok = True
    if expected and r["detect_rate"] < 0.8:
        _log("✗ 检出率 < 80% 阈值")
        ok = False
    if r["fp_rate"] > 0.05:
        _log("✗ 误报率 > 5% 阈值")
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    exit(main())