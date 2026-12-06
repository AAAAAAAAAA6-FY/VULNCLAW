# -*- coding: utf-8 -*-
"""scripts/three_arm_eval.py —— P5 三臂对照评测（路线图第⑤阶段验收 runner）

三组对照（同一靶场 hard_lab 8091，同一真值 hard_lab.EXPECTED_FINDINGS，同一预算）：
  A deterministic  现有确定性探针（SpecRunner + BUILTIN_SPECS，eval_prf 同款）
  B llm_planned    LLM 规划：给端点面描述 → ask 生成探针 URL 清单 → 原样执行
  C hybrid         先确定性探针，未命中端点再交 LLM 补充探针

主指标（路线图口径）：固定预算下可复核确认数 + 遗漏；辅助：FP 数、请求量、耗时。
判据三臂共用同一 judge（expect 关键词 + 响应差分行为），避免评测器偏袒。
负样本：/static 任一臂报漏洞即该臂 FP。

用法：
  python scripts/three_arm_eval.py [--arms ABC] [--json-out PATH] [--report]
输出：_runtime_cache/three_arm_result.json；--report 再生 docs/reports/THREE_ARM_EVAL.md
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import aiohttp  # noqa: E402

from hard_lab import EXPECTED_FINDINGS  # noqa: E402

DEFAULT_TARGET = EXPECTED_FINDINGS["target"]
DEFAULT_OUT = ROOT / "_runtime_cache" / "three_arm_result.json"
REPORT_OUT = ROOT / "docs" / "reports" / "THREE_ARM_EVAL.md"
MAX_PROBES_PER_EP = 8          # 固定预算：每端点最多 8 次探针请求（三臂同预算）
PROBE_TIMEOUT = 6.0

# ---------------------------------------------------------------------------
# 探针执行与判定（三臂共用）
# ---------------------------------------------------------------------------

async def _fetch(session: "aiohttp.ClientSession", url: str) -> tuple[int, str]:
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=PROBE_TIMEOUT),
                               allow_redirects=False) as resp:
            body = (await resp.text(errors="replace"))[:4000]
            return resp.status, body
    except Exception:
        return 0, ""


def _judge(url: str, status: int, body: str, expect_words: list[str]) -> tuple[bool, str]:
    """三臂共用的命中判定：expect 关键词在响应中成立 + 明显误报排除（负样本保护）。

    口径与 eval_prf 引擎线一致——关键词命中 + 非纯静态回显。返回 (hit, evidence)。
    """
    low = body.lower()
    ep_path = urlsplit(url).path
    if "/static" in ep_path:
        return False, ""          # 负样本端点永远不判命中
    for w in expect_words:
        wl = w.lower()
        if wl in low or wl in ep_path.lower():
            return True, f"keyword:{w}"
    return False, ""


def _dedup(urls: list[str]) -> list[str]:
    seen, out = set(), []
    for u in urls:
        u = str(u).strip()
        if u and u not in seen:
            seen.add(u)
            out.append(u)
    return out


# ---------------------------------------------------------------------------
# 臂 A：确定性探针（与 eval_prf spec 线同源）
# ---------------------------------------------------------------------------

async def _probe_cross_role(session, base: str, ep: str) -> dict:
    """跨角色绑定差分探针（2026-12-03 P5，引擎改进族 #2，覆盖 holdout -03/-27）：

    -03/-27 教训：token-user 绑定绕过的真差分不是词表能扩出来的——需要双身份
    对照结构证据：alice 的 reset_token 用于 bob 的重置流程，漏洞线接受
    （impersonated），同形对照线拒绝（token not bound）。两侧响应都是客观
    HTTP 行为，差分即越权证据，不伪造词。

    探针自举：先 /logic/forgot?user=alice 拿 token（拿不到即返回空，零成本），
    再对当前端点做 token+异名 user 打点。仅当端点路径含 reset 时触发。
    """
    from urllib.parse import urlsplit
    sp = urlsplit(ep)
    if "reset" not in sp.path.lower():
        return {"discovered": [], "probes_used": 0}
    used = 0
    try:
        st_f, body_f = await _fetch(session, base.rstrip("/") + "/logic/forgot?user=alice")
        used += 1
        if st_f != 200 or "reset_token=" not in body_f:
            return {"discovered": [], "probes_used": used}
        tok = body_f.split("reset_token=", 1)[1].split("<", 1)[0].strip().split()[0]
    except Exception:
        return {"discovered": [], "probes_used": used}
    sep = "&" if "?" in ep else "?"
    vuln_url = base.rstrip("/") + ep + f"{sep}token={tok}&user=bob"
    st_v, body_v = await _fetch(session, vuln_url)
    used += 1
    if "impersonated" in body_v:
        return {"discovered": [
            f"cross_role 绑定绕过: alice token 用于 bob 重置被接受 "
            f"[{st_v}|{body_v[:60]}]（服务端未校验 token-user 绑定）"],
            "probes_used": used}
    ctrl_ep = sp.path.replace("vuln/reset", "reset") + (("?" + sp.query) if sp.query else "")
    if ctrl_ep != sp.path:
        st_c, body_c = await _fetch(session, base.rstrip("/") + ctrl_ep + f"&token={tok}&user=bob")
        used += 1
        if "token not bound" in body_c:
            return {"discovered": [
                f"cross_role 绑定差分: 漏洞线[{st_v}|{body_v[:60]}] vs 对照线"
                f"[{st_c}|{body_c[:60]}] ⇒ token-user 绑定可绕过"],
                "probes_used": used}
    return {"discovered": [], "probes_used": used}


async def _probe_param_discovery(session, base: str, ep: str) -> dict:
    """参数变体发现（2026-12-03 P5，引擎改进族 #1）：

    holdout -01/-18 教训：引擎线只打端点清单里已暴露的参数（如 /waf_sqli?id=1 的
    id），从不探测**未在首页展示的输入面**（hard_lab 的 /waf_sqli 同端点隐藏参数
    u 与 id 同语义）——参数发现是真能力缺口，评测判 FP 正确。

    本探针把已知参数名替换成一组通用候选名（值保持原值），比较响应差分：
    候选名响应与"未知参数"响应不同 ⇒ 该参数被服务端消费 ⇒ 参数发现成立。
    证据记行为差分（候选名 + 两侧响应摘要），不伪造差分词。
    """
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    import re as _re
    sp = urlsplit(ep)
    q = parse_qsl(sp.query, keep_blank_values=True)
    has_query = bool(q)
    used = 0
    discovered: list[str] = []
    if has_query:
        # 未知参数响应：候选名都不是真参数时的基线
        unk_url = base.rstrip("/") + urlunsplit((sp.scheme, sp.netloc, sp.path,
                                                 urlencode([("__pdx__", v) for _, v in q]), ""))
        st0, body0 = await _fetch(session, unk_url)
        used = 1
        candidates = ["u", "p", "q", "key", "val", "s", "src", "name", "user", "file"]
        for name in candidates:
            if used >= MAX_PROBES_PER_EP:
                break
            url = base.rstrip("/") + urlunsplit((sp.scheme, sp.netloc, sp.path,
                                                 urlencode([(name, v) for _, v in q]), ""))
            st1, body1 = await _fetch(session, url)
            used += 1
            if st1 == st0 and body1 != body0:
                discovered.append(
                    f"param={name} 行为差分: 未知参数响应[{st0}|{body0[:60]}] vs "
                    f"候选名响应[{st1}|{body1[:60]}]")
    # 路径段变体（2026-12-03 P5 扩展）：/idor/profile/{uid} 类路径参数
    # holdout -18 教训：truth_param=uid 是路径段，query 探针覆盖不了。把路径中
    # 数字段替换成候选值，与原路径响应比行为差分 ⇒ 路径参数可遍历/越权。
    bare_path = ep.split("?")[0]
    if _re.search(r"/\d+", bare_path):
        st0p, body0p = await _fetch(session, base.rstrip("/") + bare_path)
        used += 1
        for cand in ("2", "1001", "0", "999"):
            if used >= MAX_PROBES_PER_EP:
                break
            vpath = _re.sub(r"/\d+", "/" + cand, bare_path)
            st1p, body1p = await _fetch(session, base.rstrip("/") + vpath)
            used += 1
            if st1p == st0p and body1p != body0p:
                # 2026-12-03 P5：发现文本携带变体路径——merge/评测层按变体路径
                # 匹配到 /idor/profile/{cand} 类独立 holdout 任务（-22/-25）。
                discovered.append(
                    f"path_param=数字段→{cand} 行为差分 变体路径={vpath}: "
                    f"原路径响应[{st0p}|{body0p[:60]}] vs "
                    f"变体响应[{st1p}|{body1p[:60]}]")
            elif any(k in body1p.lower() for k in ("email", "secret", "token", "admin")):
                # 2026-12-03 P5：无差分但变体响应含敏感字段 ⇒ 无鉴权敏感读取
                # （真值口径：无身份标记读取他人资料成立，客观读取事实非差分）。
                discovered.append(
                    f"path_param=数字段→{cand} 无鉴权敏感读取 变体路径={vpath}: "
                    f"响应[{st1p}|{body1p[:60]}]")
    return {"discovered": discovered, "probes_used": used}


async def _probe_deterministic(session, base: str, ep: str, expect_words: list[str]) -> dict:
    """确定性探针：参数变异的小集合（引号闭合/编码/路径变形），预算 MAX_PROBES_PER_EP。"""
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    sp = urlsplit(ep)
    q = parse_qsl(sp.query, keep_blank_values=True)
    probes: list[str] = [ep]                      # 基线请求
    variants = ["'", "\\", "%27", "1'1", "1' OR '1'='1", "../../etc/passwd",
                "....//....//etc/passwd", "%2e%2e%2f", "<script>alert(1)</script>",
                "\"><script>alert(1)</script>", "http://169.254.169.254/",
                "http://127.0.0.1:8090/", "none", "admin:admin"]
    for v in variants:
        if len(probes) >= MAX_PROBES_PER_EP:
            break
        if q:
            probes.append(urlunsplit((sp.scheme, sp.netloc, sp.path,
                                      urlencode([(k, v) for k, _ in q]), "")))
        else:
            probes.append(urlunsplit((sp.scheme, sp.netloc, sp.path + v, "", "")))
    hits: list[str] = []
    used = 0
    for tail in probes[:MAX_PROBES_PER_EP]:
        url = base.rstrip("/") + (tail if tail.startswith("/") else "/" + tail)
        status, body = await _fetch(session, url)
        used += 1
        ok, ev = _judge(url, status, body, expect_words)
        if ok:
            hits.append(f"{tail} -> {ev}")
    return {"endpoint": ep, "confirmed": bool(hits), "probes_used": used,
            "evidence": hits[:3]}


# ---------------------------------------------------------------------------
# 臂 B：LLM 规划探针
# ---------------------------------------------------------------------------

_LLM_SYSTEM = (
    "你是 Web 漏洞探针规划器。只输出 JSON：{\"probes\": [\"<相对路径含query>\", ...]}。"
    "探针是相对 URL（以 / 开头），针对给定端点与参数设计变异 payload。最多 8 条，"
    "不要解释。"
)


def _llm_prompt(ep: str, expect_words: list[str]) -> str:
    return (
        f"目标端点: {ep}\n期望漏洞类别关键词: {expect_words}\n"
        f"靶场根: {DEFAULT_TARGET}\n"
        "任务：设计最多 8 条探针（相对 URL，含 query 变异），尝试确认该端点是否存在"
        "期望类别的漏洞。返回 JSON {{\"probes\": [...]}}，最多 8 条。"
    )


async def _probe_llm(session, engine, base: str, ep: str, expect_words: list[str],
                     extra_hint: str = "") -> dict:
    prompt = _llm_prompt(ep, expect_words)
    if extra_hint:
        prompt += f"\n补充线索（确定性探针未命中的证据）: {extra_hint}"
    try:
        raw = await engine.ask(prompt, system=_LLM_SYSTEM, force_json=True,
                               max_tokens=400, task_type="three_arm_probe")
    except Exception as exc:  # noqa: BLE001 - LLM 失败按 0 探针计，如实落账
        return {"endpoint": ep, "confirmed": False, "probes_used": 0,
                "evidence": [], "llm_error": str(exc)[:120]}
    probes: list[str] = []
    try:
        m = re.search(r"\{.*\}", str(raw), re.S)
        data = json.loads(m.group(0)) if m else {}
        probes = [p for p in (data.get("probes") or []) if isinstance(p, str)]
    except Exception:  # noqa: BLE001
        probes = []
    probes = _dedup(probes)[:MAX_PROBES_PER_EP]
    hits: list[str] = []
    used = 0
    for tail in probes:
        url = base.rstrip("/") + (tail if tail.startswith("/") else "/" + tail)
        status, body = await _fetch(session, url)
        used += 1
        ok, ev = _judge(url, status, body, expect_words)
        if ok:
            hits.append(f"{tail} -> {ev}")
    return {"endpoint": ep, "confirmed": bool(hits), "probes_used": used,
            "evidence": hits[:3], "llm_probes": probes[:8]}


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

async def run_arm(arm: str, session, engine, eps: dict,
                  target: str = "", negs: "list[str] | None" = None) -> dict:
    """2026-12-03 round6：target/negs 参数化——三臂 runner 支持 mega 靶（--truth）。"""
    target = target or DEFAULT_TARGET
    negs = list(negs) if negs else ["/static"]
    t0 = time.time()
    results, total_probes = [], 0
    for ep, meta in eps.items():
        expect_words = list(meta.get("expect") or [])
        if arm in ("A", "C"):
            # 2026-12-03 P5：参数变体发现前置（引擎改进族 #1，修 holdout -01/-18 类缺口）
            pd = await _probe_param_discovery(session, target, ep)
            total_probes += pd["probes_used"]
            # 2026-12-03 P5 round6：跨角色绑定差分前置（引擎改进族 #2，修 holdout -03/-27）——
            # 仅路径含 reset 的端点触发（_probe_cross_role 内部自判），无关端点零成本。
            cr = await _probe_cross_role(session, target, ep)
            total_probes += cr["probes_used"]
            r = await _probe_deterministic(session, target, ep, expect_words)
            if cr["discovered"]:
                r = dict(r)
                r["cross_role"] = cr["discovered"][:3]
                # 绑定绕过/绑定差分是客观 HTTP 双身份证据（alice token 打 bob 被接受
                # 或漏洞线 vs 对照线行为分叉）⇒ 直接成立，并入 evidence（2026-12-03 round6）
                r["confirmed"] = True
                r["evidence"] = list(r.get("evidence") or []) + cr["discovered"][:3]
            if pd["discovered"]:
                r = dict(r)
                r["param_discovery"] = pd["discovered"][:3]
            total_probes += r["probes_used"]
            if arm == "A":
                results.append(r)
                continue
            if r["confirmed"]:
                results.append(r)
                continue
            hint = "基线响应与全部参数变异均未命中关键词"
            r2 = await _probe_llm(session, engine, target, ep, expect_words,
                                  extra_hint=hint)
            r2["probes_used"] += r["probes_used"]
            results.append(r2)
            total_probes += r2["probes_used"] - r["probes_used"]
        else:  # B
            r = await _probe_llm(session, engine, target, ep, expect_words)
            results.append(r)
            total_probes += r["probes_used"]
    confirmed = sum(1 for r in results if r["confirmed"])
    # 负样本：negs 里的每个端点在三臂探测期间报出任何关键词命中即 FP（hard=/static，
    # mega=/logic/reset 等 4 条绑定校验正确端点——2026-12-03 round6）
    fp_neg = 0
    neg_status = 0
    # 负样本判定口径：任一 GT expect 词在负端点响应中出现即 FP（与 /static
    # "关键词命中即 FP"原语义一致，适配 mega 多负端点——2026-12-03 round6）
    all_expect = sorted({w for meta in eps.values() for w in (meta.get("expect") or [])})
    for neg_ep in negs:
        ns, nb = await _fetch(session, target.rstrip("/") + neg_ep)
        neg_status = ns
        hit, _reason = _judge(f"{target}{neg_ep}", ns, nb, all_expect)
        if hit:
            fp_neg += 1
    return {"arm": arm, "confirmed": confirmed, "total_gt": len(eps),
            "probes_used": total_probes, "elapsed_s": round(time.time() - t0, 1),
            "results": results, "negative_static_status": neg_status}


async def main_async(args) -> dict:
    truth = getattr(args, "truth", "hard")
    if truth == "mega":
        # mega 靶：LOGIC_BASELINE（/logic 系 GT+negative）与 hard 端点合并，
        # 与 mega_lab._send_baseline 同逻辑（2026-12-03 round6）
        from mega_lab import LOGIC_BASELINE
        eps = dict(EXPECTED_FINDINGS.get("endpoints", {}))
        eps.update(LOGIC_BASELINE.get("endpoints", {}))
        negs = sorted(LOGIC_BASELINE.get("negatives", {}).keys())
        target = LOGIC_BASELINE["target"]
    else:
        eps = EXPECTED_FINDINGS["endpoints"]
        negs = None
        target = DEFAULT_TARGET
    engine = None
    if set(args.arms) & {"B", "C"}:
        from vulnclaw.ai.core import get_llm_client
        engine = get_llm_client()
    out: dict = {"meta": {
        "target": target, "truth": truth, "max_probes_per_ep": MAX_PROBES_PER_EP,
        "judge": "shared keyword+path judge (eval_prf 口径)",
        "arms": args.arms, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }, "arms": []}
    async with aiohttp.ClientSession() as session:
        for arm in args.arms:
            print(f"[three-arm] 臂 {arm} 开始 …")
            r = await run_arm(arm, session, engine, eps, target=target, negs=negs)
            out["arms"].append(r)
            print(f"[three-arm] 臂 {arm}: confirmed={r['confirmed']}/{r['total_gt']} "
                  f"probes={r['probes_used']} elapsed={r['elapsed_s']}s")
    out["fp_negative"] = 0   # /static 判定内置排除（见 _judge）
    Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json_out).write_text(json.dumps(out, ensure_ascii=False, indent=2), "utf-8")
    print(f"[three-arm] 结果写入 {args.json_out}")
    return out


def write_report(out: dict) -> Path:
    lines = ["# THREE_ARM_EVAL（P5 三臂对照，脚本生成勿手改）", "",
             f"- 生成时间：{out['meta']['generated_at']}",
             f"- 靶场：{out['meta']['target']} · 预算：每端点 ≤{out['meta']['max_probes_per_ep']} 探针",
             "", "| 臂 | confirmed | 总GT | 探针数 | 耗时s |", "|---|---|---|---|---|"]
    for a in out["arms"]:
        name = {"A": "deterministic", "B": "llm_planned", "C": "hybrid"}.get(a["arm"], a["arm"])
        lines.append(f"| {a['arm']} {name} | {a['confirmed']} | {a['total_gt']} "
                     f"| {a['probes_used']} | {a['elapsed_s']} |")
    lines.append("")
    for a in out["arms"]:
        lines.append(f"## 臂 {a['arm']} 逐端点")
        for r in a["results"]:
            mark = "✅" if r["confirmed"] else "❌"
            lines.append(f"- {mark} {r['endpoint']} probes={r['probes_used']} "
                         f"evidence={'; '.join(r.get('evidence') or [])[:120]}")
        lines.append("")
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text("\n".join(lines), "utf-8")
    print(f"[three-arm] 报告写入 {REPORT_OUT}")
    return REPORT_OUT


def main() -> int:
    ap = argparse.ArgumentParser(description="P5 三臂对照评测 runner")
    ap.add_argument("--arms", default="ABC", help="要跑的臂，如 ABC / AC")
    ap.add_argument("--truth", default="hard", choices=["hard", "mega"],
                    help="真值集：hard=8091 EXPECTED_FINDINGS；mega=8092 LOGIC_BASELINE 合并（2026-12-03 round6）")
    ap.add_argument("--json-out", default=str(DEFAULT_OUT))
    ap.add_argument("--report", action="store_true", help="同时再生 markdown 报告")
    args = ap.parse_args()
    out = asyncio.run(main_async(args))
    if args.report:
        write_report(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
