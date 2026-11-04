# -*- coding: utf-8 -*-
"""Rebuilt from scripts/__pycache__/detect_regression.cpython-314.pyc (06:11 compile).

The 16,300-byte working source was accidentally overwritten on 2026-10-21;
this reconstruction was recovered from the retained bytecode and verified
against the pyc module on the R17 report (tier/reachable/covered included).

2026-10-25 P0-6「评测口径可配置化」：
  在此之前，「关闭 A 类能力后的检出率」只能靠**离线集合差**估上界（拿两轮报告的
  TP 集合手工相减），不是在同一份产物上重算 ⇒ 无法证明差值真是该能力贡献的。
  现在补三个**纯评测侧**开关，扫描链路一行不动：
    --engine-denylist ENGINE1,ENGINE2  事后过滤 finding（读 engine / bundle_engine 两处）
    --config-hash                       真值表+denylist+报告路径 → sha256 前 16 位，打在结果末尾
    --compare BASELINE_JSON             本次 vs 基线的端点级差异（TP→FN / FN→TP）
"""

import argparse
import glob
import hashlib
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

# finding 的引擎归属字段：两条生产链路各写各的（phases_executor 批量分支写
# bundle_engine，单引擎分支写 engine），所以 denylist 必须**两处都看**，
# 只看一处会把另一条链路的产物判成「无归属」而静默漏放。
#: 一条 finding 声明的引擎归属字段（按优先级）。
#:
#: 2026-10-25 实测修正：原口径只有 engine 与 bundle_engine 两处，
#: 而 R31 报告里 152/196 条 finding 没有 engine 字段（占 78%）。
#: 它们的归属在 source 字段里（dependency_manifest 37 / agent_coordinator 27 /
#: js_library_cve 20 / ffuf 20 / local_filter 8 等）。
#: 漏掉 source 意味着 denylist 根本没法过滤这 78% 的 finding，
#: 「关掉某类引擎后检出率如何」这类实验对绝大多数 finding 是无效的。
#: P0-4 的 evidence_ref 已经把 source 算进引擎锚了，这里必须对齐同一口径。
ENGINE_FIELDS = ("engine", "bundle_engine", "source")


def _log(msg):
    print(f'[regression] {msg}', flush=True)


def _import_expected(target):
    try:
        sys.path.insert(0, HERE)
        local_lab = __import__("local_lab")
        if local_lab.EXPECTED_FINDINGS.get("target") == target:
            return local_lab.EXPECTED_FINDINGS
        return None
    except Exception as e:  # noqa: BLE001 - [probe] 读 local_lab 阈值失败已记日志，用默认
        _log(f'无法导入 local_lab 真值表（仅做误报统计）: {e}')
        return None


def _ensure_lab(target):
    try:
        with urllib.request.urlopen(target, timeout=3) as r:
            if r.status == 200:
                _log(f'靶机已存活: {target}')
                return True
    except Exception:  # noqa: BLE001 - [probe] 探活失败本身就是『不可用』这一结论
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
            except Exception:  # noqa: BLE001 - [probe] 单次探活失败继续重试
                continue
    except Exception as e:  # noqa: BLE001 - [probe] local_lab 起不来已记日志，继续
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


def _is_degraded_scan(report_path: str) -> bool:
    """判断一份报告是否来自**降级扫描**（LLM 全熔断等）。

    2026-10-25 P1-9 / AGT §6.2 第 8 条：降级扫描会污染 FP / 检出率基线
    （未执行的引擎不产出 finding ⇒ 端点被记成 FN；误报/漏报口径全歪）。
    判据：读同轮的 coverage.json，看 degradation.ai_degraded。
    """
    try:
        d = os.path.dirname(os.path.abspath(report_path))
        cov = os.path.join(d, "coverage.json")
        if not os.path.isfile(cov):
            return False
        with open(cov, "r", encoding="utf-8") as f:
            data = json.load(f)
        deg = data.get("degradation") or {}
        return bool(deg.get("ai_degraded"))
    except Exception:  # noqa: BLE001 - 判不出来就当没降级（不阻断对账）
        return False


def _latest_report(expected_target: str = ""):
    """取最新报告 JSON。

    2026-10-25 归档坑修复：扫描结束时报告会被搬进 reports_archive.zip，
    REPORT_DIR 下 report_*.json 数量变 0 ⇒ 本函数抛 FileNotFoundError，
    而调用方若已有一份旧报告在手就会**静默拿旧报告对账**（实测踩过：
    差点把 R35 的 81.9% 误判成检出率退化，实际那是 lab-hinted 关闭的对照轮）。
    现在：目录为空时自动从 archive 取最新一份，且**显式打印来源**，不许静默。

    2026-10-26 P1（体检报告复核）：归档兜底**必须校验 target** —— 原实现按
    date_time 取归档里最新的 report_*.json，实测会取到 18108 的报告去对 8090
    的端点算 TP/检出率（看起来正常、实则完全无关）。传 `expected_target` 时
    候选必须 target 匹配；匹配不到就抛错（宁可失败，不可错算）。
    """
    files = list(glob.glob(os.path.join(REPORT_DIR, "report_*.json")))
    if files:
        files.sort(key=os.path.getmtime, reverse=True)
        return files[0]

    # 兜底：从归档里取**target 匹配**的最新报告
    # 2026-10-26 P1（体检报告复核）：原实现按 date_time 取归档里最新的 report_*.json，
    # **不校验 target** ⇒ 实测会取到 18108 的报告去对 8090 的端点集合算 TP/检出率
    # ⇒ 得到一个看起来正常、实则完全无关的数字（日志打印了来源，但评分照算）。
    # 修法：候选必须 target 匹配才可入备选；匹配不到就报错（宁可失败，不可错算）。
    arch = os.path.join(REPORT_DIR, "reports_archive.zip")
    if os.path.isfile(arch):
        import zipfile
        try:
            _want = str(expected_target or "").rstrip("/").lower()
            with zipfile.ZipFile(arch) as zf:
                cands = [i for i in zf.infolist()
                         if os.path.basename(i.filename).startswith("report_")
                         and i.filename.endswith(".json")]
                if _want:
                    # 按 target 匹配过滤（打开 JSON 看 target 字段，防文件名骗人）
                    matched = []
                    for i in cands:
                        try:
                            with zf.open(i) as src:
                                _d = json.loads(src.read().decode("utf-8", "ignore"))
                        except Exception:  # noqa: BLE001 - 单份坏档不阻断
                            continue
                        # 见 docs/records/incidents/2026-11-01-archive-null-report-member.md
                        # 归档里实测有 1/460 份成员内容是 JSON `null`（写入时被截断/清空），
                        # 原实现直接 `_d.get(...)` ⇒ AttributeError: 'NoneType' object
                        # has no attribute 'get'，把整条归档兜底链路打断，最终表现为
                        # `--no-scan --config-hash` 拿不到任何输出（评测指纹为空）。
                        if not isinstance(_d, dict):
                            continue
                        got = str(_d.get("target") or "").rstrip("/").lower()
                        if got == _want:
                            matched.append(i)
                    if matched:
                        cands = matched
                    else:
                        _log(f'⚠️ 归档里有 {len(cands)} 份 report_*.json，'
                             f'但没有一份 target=={_want} ⇒ 拒绝兜底（不可用别的目标算检出率）')
                        raise FileNotFoundError(
                            f'归档无 target=={_want} 的报告（兜底拒绝错算）')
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
        except FileNotFoundError:
            raise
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
    except Exception as e:  # noqa: BLE001 - [probe] 单档定位失败已记日志，继续下一档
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


def _parse_denylist(raw):
    """`ENGINE1,ENGINE2` → 有序去重元组；空/None → 空元组（= 不过滤）。

    大小写与首尾空白都归一：引擎名是自由字符串，同一条 finding 上
    可能出现 `XSS` / `xss` / ` xss `，按字面比会把"禁了但没禁掉"伪装成
    "该引擎本来就没产出"。
    """
    out, seen = [], set()
    for part in str(raw or "").split(","):
        name = part.strip().lower()
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return tuple(out)


def _finding_engines(v):
    """一条 finding 声明的引擎归属（engine 与 bundle_engine 两处合并）。

    返回**原始大小写**的有序去重列表；都没有则空列表（= 无归属，denylist 放行）。
    """
    out = []
    for field in ENGINE_FIELDS:
        raw = str(v.get(field) or "").strip()
        if raw and raw not in out:
            out.append(raw)
    return out


def _is_denied(v, denylist):
    """该 finding 是否被 denylist 命中。

    口径：**任一**归属字段命中即排除（并集语义）。理由是与"关闭某类能力"等价——
    只要这条结论的归属里带了被关掉的引擎，它就不再是「关掉该类能力后还能拿到」的证据。
    无归属字段的 finding 一律放行：denylist 只否决"明确归给该引擎"的结论，
    不把"没写归属"当成"归属可疑"。
    """
    if not denylist:
        return False
    return any(e.lower() in denylist for e in _finding_engines(v))


def _filter_by_denylist(vulns, denylist):
    """事后过滤：只用报告里已有的 finding，**绝不**参与扫描/重跑。

    返回 (保留列表, 被排除列表)。denylist 为空时原样返回同一列表对象，
    保证「空 denylist ≡ 不加参数」在对象层面也成立（见 tests/test_denylist_eval.py）。
    """
    if not denylist:
        return vulns, []
    kept, dropped = [], []
    for v in vulns:
        (dropped if _is_denied(v, denylist) else kept).append(v)
    return kept, dropped


def _config_hash(expected, denylist, report_path):
    """本次评测的配置指纹（前 16 位 hex）。

    覆盖三样东西：
      · 真值表（target + endpoints + negatives）——分母口径
      · denylist——分子口径
      · 报告路径（basename）——被评的产物
    不含时间戳/绝对路径：同一输入两次跑必须同值，换 denylist 必须变值。
    json.dumps(sort_keys=True) 保证键序无关；真值表内部若有不可 JSON 化的对象
    会走 repr 兜底，不让指纹生成把整个评测打断。
    """
    truth = {}
    if expected:
        truth = {
            "target": expected.get("target"),
            "endpoints": expected.get("endpoints") or {},
            "negatives": sorted((expected.get("negatives") or {}).keys()),
        }
    try:
        truth_blob = json.dumps(truth, ensure_ascii=False, sort_keys=True, default=repr)
    except Exception:  # noqa: BLE001 - 指纹不可用不该拖垮评测
        truth_blob = repr(truth)
    payload = {
        "truth": hashlib.sha256(truth_blob.encode("utf-8")).hexdigest(),
        "denylist": list(denylist or ()),
        "report": os.path.basename(str(report_path or "")),
    }
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _norm_path(value):
    """端点 → 归一化路径：去 query、去尾斜杠；根路径保留为 "/"。

    真值表里的键是 `/xss?q=` 这种**带参**形式，报告里的 url 是完整 URL；
    两边都过这个函数才能对上，否则 `/xss` 与 `/xss/` 会被算成一退一进。
    """
    p = _urlparse(str(value or "")).path if "://" in str(value or "") else str(value or "")
    p = p.split("?")[0].rstrip("/")
    return p or "/"


def _tp_paths_of(result):
    """评测结果 → {端点路径: 命中类型}；路径口径与 _evaluate 内部一致（去 query）。"""
    out = {}
    for ep, _ptype in (result or {}).get("tp") or []:
        out[_norm_path(ep)] = _ptype
    return out


def _compare_runs(cur, base):
    """本次 vs 基线：端点级差异（TP→FN 回归 / FN→TP 修复）。

    basline 既可以是本脚本的结果 JSON（含 tp/fn），也可以是**扫描报告原文**
    （含 vulnerabilities）——后者更常用：手边往往只有上一轮的 report.json，
    没有那轮的评测结果。两种输入都解析成 {路径: 类型} 再比。
    """
    def _norm(obj):
        if isinstance(obj, dict) and ("tp" in obj or "fn" in obj):
            tp = _tp_paths_of(obj)
            fn = [_norm_path(e) for e in (obj.get("fn") or [])]
            return tp, fn
        vulns = []
        if isinstance(obj, dict):
            vulns = obj.get("vulnerabilities") or obj.get("findings") or []
        tp = {}
        for v in vulns:
            p = _norm_path(v.get("url"))
            tp.setdefault(p, v.get("type"))
        return tp, []

    cur_tp, cur_fn = _norm(cur)
    base_tp, base_fn = _norm(base)
    # FN 只在基线自带 fn 列表时可信；报告态基线没有分母信息 ⇒ 只用 TP 集合做差
    base_hit = set(base_tp)
    cur_hit = set(cur_tp)
    regressed = sorted(base_hit - cur_hit)          # 基线拿到、本次丢失 → TP 变 FN
    repaired = sorted(cur_hit - base_hit)           # 基线没有、本次拿到 → FN 变 TP
    return {
        "base_tp": len(base_hit),
        "cur_tp": len(cur_hit),
        "regressed": regressed,
        "repaired": repaired,
        "base_fn": len(base_fn),
        "cur_fn": len(cur_fn),
    }


def _print_compare(cmp, base_label):
    print(f'  ── 对比基线：{base_label} ──')
    print(f'  TP: 基线 {cmp["base_tp"]} → 本次 {cmp["cur_tp"]}  '
          f'(净 {cmp["cur_tp"] - cmp["base_tp"]:+d})')
    print(f'  ↓ 回归 (TP→FN): {len(cmp["regressed"])}'
          + (("  " + ", ".join(cmp["regressed"][:20])) if cmp["regressed"] else ""))
    print(f'  ↑ 修复 (FN→TP): {len(cmp["repaired"])}'
          + (("  " + ", ".join(cmp["repaired"][:20])) if cmp["repaired"] else ""))


def _evaluate(report_path, expected, denylist=()):
    with open(report_path, "r", encoding="utf-8") as f:
        report = json.load(f)
    vulns_all = report.get("vulnerabilities") or report.get("findings") or []
    _log(f'报告 {os.path.basename(report_path)}: {len(vulns_all)} 条 vulnerabilities')

    # ★ P0-6 关键：denylist 在这里**事后过滤**报告里已有的 finding。
    # 过滤发生在 _run_scan 之后、纯内存列表上：不改请求、不改引擎开关、不重扫，
    # 所以「关闭 A 类能力」的差值只可能来自 A 类自己的产出，不会被调度/去重/
    # 互相抑制这些副作用污染（那正是离线集合差算不准的原因）。
    vulns, denied = _filter_by_denylist(vulns_all, denylist)
    if denylist:
        _log(f'denylist={",".join(denylist)}：排除 {len(denied)} 条 finding'
             f'（{len(vulns_all)} → {len(vulns)}），未触发任何重扫')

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

    denied_paths = sorted({_urlparse(str(v.get("url") or "")).path.rstrip("/")
                           for v in denied if v.get("url")})

    return {
        "report": os.path.basename(report_path),
        "total_vulns": len(vulns),
        "total_vulns_raw": len(vulns_all),
        "denylist": list(denylist or ()),
        "denied_count": len(denied),
        "denied_paths": denied_paths,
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
    if r.get("denylist"):
        print(f'  引擎排除(denylist): {",".join(r["denylist"])}  '
              f'排除 finding: {r.get("denied_count", 0)} 条'
              f'（原 {r.get("total_vulns_raw", r["total_vulns"])} → {r["total_vulns"]}）')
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
    if r.get("config_hash"):
        print(f'  配置指纹(config-hash): {r["config_hash"]}  '
              f'(真值表+denylist+报告路径, sha256 前16位)')
    print("============================================================")


def main():
    for _s in (sys.stdout, sys.stderr):
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=DEFAULT_TARGET)
    ap.add_argument("--no-scan", action="store_true")
    # 2026-10-25 P1-9 / AGT §6.2 第 8 条：回归基线保护。
    # 降级扫描（LLM 全熔断）会让未执行的引擎不产出 finding ⇒ 端点被误记成 FN，
    # 污染 FP / 检出率基线。默认**排除**降级扫描并显式说明排除了哪一份。
    ap.add_argument("--exclude-degraded", dest="exclude_degraded",
                    action="store_true", default=True,
                    help="排除降级扫描（默认开）。降级扫描会污染 FP/检出率基线")
    ap.add_argument("--include-degraded", dest="exclude_degraded",
                    action="store_false",
                    help="不排除降级扫描（仅用于诊断降级本身的影响）")
    ap.add_argument(
        "--engine-denylist", default="",
        help="按引擎名排除 finding 后再算检出率，逗号分隔（如 xss,sqli）。"
             "只在 --no-scan 的评测侧生效：事后过滤报告里的 finding，不影响扫描。",
    )
    ap.add_argument(
        "--config-hash", action="store_true",
        help="输出本次评测的配置指纹（真值表+denylist+报告路径 的 sha256 前 16 位）。",
    )
    ap.add_argument(
        "--compare", default="",
        help="基线 JSON（本脚本结果或扫描报告原文），给出端点级差异：TP→FN / FN→TP。",
    )
    args = ap.parse_args()
    denylist = _parse_denylist(args.engine_denylist)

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
        report = _latest_report(args.target)
    except FileNotFoundError as e:
        _log(str(e))
        return 2
    # 2026-10-25 P1-9：回归基线保护 —— 降级扫描不参与基线（会污染 FP/检出率口径）
    if args.exclude_degraded and _is_degraded_scan(report):
        _log('⚠️ ���报告是**降级扫描**（LLM 全熔断等）⇒ 其 FP/检出率不可作基线。')
        _log('   降级扫描会因未执行的引擎不产出 finding 而把端点误记成 FN。')
        _log('   如需诊断降级影响，请显式加 --include-degraded。')
        return 3
    _log(f'使用报告: {report}')

    r = _evaluate(report, expected, denylist)
    if args.config_hash:
        r["config_hash"] = _config_hash(expected, denylist, report)
    _print_result(r)

    if args.compare:
        _base_path = args.compare
        if not os.path.isfile(_base_path):
            _log(f'✗ 基线不存在: {_base_path}')
            return 2
        try:
            with open(_base_path, "r", encoding="utf-8") as f:
                _base_obj = json.load(f)
        except Exception as e:  # noqa: BLE001 - 基线坏了要显式失败，不许静默当"无差异"
            _log(f'✗ 基线 JSON 解析失败: {e}')
            return 2
        cmp = _compare_runs(r, _base_obj)
        r["compare"] = cmp
        _print_compare(cmp, os.path.basename(_base_path))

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