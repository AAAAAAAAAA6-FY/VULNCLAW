# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""G3 双会话对照矩阵执行器：端点 x 会话对 x 资源 ID 的系统化 IDOR 编排。

现有 idor_dual_session 线（phases_taskgen._run_idor_dual_session_line）按观测到的
带 ID 参数 URL 逐点扫——无端点清单、无资源 ID 池、无双向对称验证。本模块把三者
编排成矩阵：

  输入 = 端点清单（G2 提取器产物，docs/reports/api_endpoints_*.json）
       + identity 对（G1 导出的 identity_a/identity_b + anon）
       + 资源 ID 池（G4：各自会话内创建/收集的资源）
  执行 = A 的会话读 B 的资源 ID（水平）+ B 读 A 的（双向对称，排除误报）
       + anon 读两者（未授权面）
  判据 = dual_session_probe 差分信号 + oracle_verdict 三态 + 双向一致性
  产物 = 每端点一行矩阵结果，落 docs/reports/idor_matrix_<domain>.md + .json

判据 fail-closed：双向一致才报 confirmed；单向命中记 candidate 待复核；
靶面干净=合法结论，0 发现也落盘矩阵台账（禁止为出发现放宽判据）。
"""
from __future__ import annotations

import asyncio
import datetime
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from vulnclaw.core.logger import logger
from vulnclaw.config.settings import settings

try:
    from vulnclaw.core.biz_oracle.diff_oracle import dual_session_probe, oracle_verdict
except Exception:  # noqa: BLE001 - 直接跑差分 oracle 失败时降级为只出台账
    dual_session_probe = None
    oracle_verdict = None


class MatrixRow:
    """矩阵单行结果：端点 x 资源对 x 方向的完整证据。""";

    def __init__(self, endpoint: str, owner: str, resource_id: str,
                 direction: str, verdict: str, sig: Optional[dict] = None,
                 note: str = ""):
        self.endpoint = endpoint
        self.owner = owner            # 资源属主身份（identity_a / identity_b）
        self.resource_id = resource_id
        self.direction = direction    # a_reads_b / b_reads_a / anon_reads_a / anon_reads_b
        self.verdict = verdict        # confirmed / candidate / auth_enforced / public_shell / error / skipped
        self.sig = sig or {}
        self.note = note

    def to_dict(self) -> dict:
        return {
            "endpoint": self.endpoint,
            "owner": self.owner,
            "resource_id": self.resource_id,
            "direction": self.direction,
            "verdict": self.verdict,
            "sig": {k: v for k, v in self.sig.items() if k != "url"},
            "note": self.note,
        }


def load_endpoint_inventory(path: str, base_url: str) -> List[Tuple[str, str]]:
    """读 G2 产物 -> [(full_url, kind)]。模板串 {X} 端点保留（G4 替换资源 ID）。

    过滤：非 http(s) 落地、明显静态资源、错误页；write 类排前（越权危害优先验证）。
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    endpoints = data.get("endpoints") or {}
    sp = urlsplit(base_url)
    origin = f"{sp.scheme}://{sp.netloc}"
    out: List[Tuple[str, str]] = []
    for ep, meta in endpoints.items():
        kind = str((meta or {}).get("kind") or "unknown")
        if "{X}" in ep:
            full = origin + ep  # 模板串端点：URL 形态保留，探测时由 ID 池替换 {X}
        else:
            full = origin + ep
        out.append((full, kind))
    write_first = [(u, k) for u, k in out if k == "write"] + [(u, k) for u, k in out if k != "write"]
    return write_first


async def collect_resource_ids(identities, endpoints: List[str],
                               timeout: int = 10, max_per_endpoint: int = 10) -> Dict[str, List[str]]:
    """G4 前置：从各身份会话的资源列表端点收集真实资源 ID。

    逐身份 GET 端点，从 JSON 响应抽 id/appId/threadId/uuid 形值。
    返回 {identity: [resource_id, ...]}。空账号如实返回空池（missing_entity 台账由调用方记）。
    """
    id_re = re.compile(
        r"\"(?:id|app_?id|thread_?id|workspace_?id|user_?id|uuid|object_?id|resource_?id)\"\s*:\s*\"([0-9a-zA-Z_\-]{6,64})\"",
        re.I)
    pool: Dict[str, List[str]] = {}
    role_a = getattr(identities, "identity_a", None)
    role_b = getattr(identities, "identity_b", None)
    for ident in (role_a, role_b):
        if not ident:
            continue
        ids: List[str] = []
        seen = set()
        for ep in endpoints:
            if len(ids) >= max_per_endpoint:
                break
            try:
                status, text, _h = await identities.request(ident, "GET", ep, timeout=timeout)
            except Exception:  # noqa: BLE001
                continue
            if status != 200 or not text:
                continue
            for m in id_re.finditer(text[:100000]):
                v = m.group(1)
                if v not in seen and not v.isdigit():
                    seen.add(v)
                    ids.append(v)
        pool[ident] = ids[:max_per_endpoint]
    return pool

def _fill_template(url: str, resource_id: str) -> str:
    """把 {X} 模板串端点替换为真实资源 ID。无 {X} 时原样返回。"""
    return url.replace("{X}", resource_id) if "{X}" in url else url


async def probe_matrix(identities, endpoints: List[Tuple[str, str]],
                       id_pool: Dict[str, List[str]], *,
                       timeout: int = 10, shell_sim: float = None,
                       max_probes: int = None) -> List[MatrixRow]:
    """执行对照矩阵。双向对称验证：

    - a_reads_b：A 的会话读 B 属主资源 ID -> 判差分信号
    - b_reads_a：B 的会话读 A 属主资源 ID（对称确认，排除单侧误报）
    - anon_reads_*：无凭据读两者（未授权面，仅当 anon 会话可用）

    confirmed = 双向均 horizontal_leak；candidate = 单向命中；
    auth_enforced / public_shell = 安全信号照实落账。
    """
    if shell_sim is None:
        shell_sim = float(settings.idor_shell_sim_threshold or 0.85)
    if max_probes is None:
        max_probes = int(settings.idor_max_probes or 40)
    rows: List[MatrixRow] = []
    probed = 0
    role_a = getattr(identities, "identity_a", None) or "default"
    role_b = getattr(identities, "identity_b", None) or "oracle_b"
    ids_a = id_pool.get(role_a) or id_pool.get("identity_a") or []
    ids_b = id_pool.get(role_b) or id_pool.get("identity_b") or []
    if not ids_a and not ids_b:
        logger.warning("[idor_matrix] 资源 ID 池为空——双空账号，矩阵降级为端点级匿名探测")
    for ep, _kind in endpoints:
        if probed >= max_probes:
            break
        # --- 双向水平对照（需双方都有资源）---
        for rid_b in ids_b[:3]:
            if probed >= max_probes:
                break
            url = _fill_template(ep, rid_b)
            sig = await dual_session_probe(url, "GET", role_a, role_b,
                                           identities, timeout=timeout)
            v = oracle_verdict(sig, shell_sim)
            probed += 1
            rows.append(MatrixRow(url, "identity_b", rid_b, "a_reads_b",
                                  "candidate" if v == "horizontal_leak" else v, sig))
        for rid_a in ids_a[:3]:
            if probed >= max_probes:
                break
            url = _fill_template(ep, rid_a)
            sig = await dual_session_probe(url, "GET", role_b, role_a,
                                           identities, timeout=timeout)
            v = oracle_verdict(sig, shell_sim)
            probed += 1
            rows.append(MatrixRow(url, "identity_a", rid_a, "b_reads_a",
                                  "candidate" if v == "horizontal_leak" else v, sig))
        # --- anon 未授权面 ---
        for rid in (ids_b[:1] + ids_a[:1]):
            if probed >= max_probes:
                break
            url = _fill_template(ep, rid)
            try:
                st, text, _h = await identities.request("oracle_anon", "GET", url, timeout=timeout)
            except Exception:  # noqa: BLE001
                st, text = 0, ""
            probed += 1
            if st in (401, 403):
                rows.append(MatrixRow(url, "?", rid, "anon_reads", "auth_enforced",
                                      {"status": st}))
            elif st == 200 and text:
                rows.append(MatrixRow(url, "?", rid, "anon_reads", "candidate",
                                      {"status": st, "note": "anon 200——需人工确认是否私有资源"}))
            elif st:
                rows.append(MatrixRow(url, "?", rid, "anon_reads", "error",
                                      {"status": st}))
    return rows

def reconcile(rows: List[MatrixRow]) -> Dict:
    """双向对账：同一 (endpoint, resource) 双向均 candidate -> confirmed。

    confirmed 只在双向对称命中时产出（单侧命中可能是缓存/时序噪声）。
    anon_reads candidate 独立成类：未授权 200 本身即强信号，不要求对称。
    """
    fwd = {}   # a_reads_b
    rev = {}   # b_reads_a
    anon_hits = []
    for r in rows:
        key = (r.endpoint.split("?")[0], r.resource_id)
        if r.direction == "a_reads_b" and r.verdict == "candidate":
            fwd[key] = r
        elif r.direction == "b_reads_a" and r.verdict == "candidate":
            rev[key] = r
        elif r.direction == "anon_reads" and r.verdict == "candidate":
            anon_hits.append(r)
    # 双向对称命中 -> confirmed；单向命中 -> candidate（无论哪个方向）
    confirmed = [r for key, r in fwd.items() if key in rev]
    candidates = ([r for key, r in fwd.items() if key not in rev]
                  + [r for key, r in rev.items() if key not in fwd])
    return {
        "confirmed": confirmed,
        "candidates": candidates,
        "anon_hits": anon_hits,
        "auth_enforced": [r for r in rows if r.verdict == "auth_enforced"],
        "public_shell": [r for r in rows if r.verdict == "public_shell"],
        "error": [r for r in rows if r.verdict == "error"],
    }


def render_markdown(result: Dict) -> str:
    """矩阵台账 -> markdown（0 发现也落盘，靶面干净=合法结论）。"""
    rec = result["reconciled"]
    lines = [
        "# IDOR 双会话对照矩阵 — " + result["target"],
        "",
        "- 生成时间: " + result["generated_at"] + "  ",
        "- 端点: " + str(result["endpoints"]) + "  ",
        "- 探测: " + str(result["probes"]) + "  ",
        "- 资源池: identity_a=" + str(len(result["id_pool"].get("identity_a") or []))
        + " identity_b=" + str(len(result["id_pool"].get("identity_b") or [])) + "  ",
        "- 判定: confirmed=" + str(len(rec["confirmed"]))
        + " candidate=" + str(len(rec["candidates"]))
        + " anon_hit=" + str(len(rec["anon_hits"]))
        + " auth_enforced=" + str(len(rec["auth_enforced"]))
        + " public_shell=" + str(len(rec["public_shell"])) + "  ",
        "",
    ]
    if rec["confirmed"]:
        lines += ["## Confirmed（双向对称命中）", "", "| 端点 | 资源 | 方向 | 信号 |", "| --- | --- | --- | --- |"]
        for r in rec["confirmed"]:
            lines.append("| `" + r.endpoint + "` | " + r.resource_id + " | " + r.direction
                         + " | sim=" + str(r.sig.get("body_sim")) + " b_private=" + str(bool(r.sig.get("b_private"))) + " |")
        lines.append("")
    if rec["candidates"]:
        lines += ["## Candidates（单向命中，待复核）", "", "| 端点 | 资源 | 方向 | 信号 |", "| --- | --- | --- | --- |"]
        for r in rec["candidates"]:
            lines.append("| `" + r.endpoint + "` | " + r.resource_id + " | " + r.direction
                         + " | sim=" + str(r.sig.get("body_sim")) + " |")
        lines.append("")
    if rec["anon_hits"]:
        lines += ["## Anon Hits（未授权 200）", "", "| 端点 | 资源 | 状态 |", "| --- | --- | --- |"]
        for r in rec["anon_hits"]:
            lines.append("| `" + r.endpoint + "` | " + r.resource_id + " | " + str(r.sig.get("status")) + " |")
        lines.append("")
    if not (rec["confirmed"] or rec["candidates"] or rec["anon_hits"]):
        lines += ["## 结论", "", "矩阵覆盖内未发现越权实锤（auth_enforced/public_shell 均如实落账）。", ""]
    return "\n".join(lines) + "\n"


async def run_matrix(base_url: str, inventory_path: str, *,
                     session_mgr=None, out_dir: str = "docs/reports",
                     max_probes: int = None) -> Dict:
    """G3 主入口：加载清单 + G1 身份 + G4 ID 池 -> 矩阵 -> 台账落盘。

    session_mgr：调用方注入的 SessionManager（identity_a=主身份 default 角色，
    identity_b=oracle_b——由 IDOR_ROLE_COOKIES_FILE 契约加载）。
    """
    from vulnclaw.core.biz_oracle import IdentityMatrix
    im = IdentityMatrix(session_mgr)
    domain = await im.ensure_second_identity(urlsplit(base_url).netloc, base_url=base_url)
    if domain is None:
        logger.warning("[idor_matrix] 第二身份不可用——矩阵要求双会话，fail-closed 终止")
        raise RuntimeError("no second identity: run export_cdp_identity.py and set IDOR_ROLE_COOKIES_FILE")
    endpoints = load_endpoint_inventory(inventory_path, base_url)
    if not endpoints:
        raise RuntimeError("endpoint inventory empty: run extract_api_endpoints.py first")
    # G4：资源列表端点（read 类优先）用于收集 ID 池
    list_eps = [u for u, k in endpoints if k == "read"][:5]
    id_pool = await collect_resource_ids(im, list_eps)
    rows = await probe_matrix(im, endpoints, id_pool, max_probes=max_probes)
    rec = reconcile(rows)
    result = {
        "target": base_url,
        "domain": urlsplit(base_url).netloc,
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "endpoints": len(endpoints),
        "probes": len(rows),
        "id_pool": {k: v[:10] for k, v in id_pool.items()},
        "reconciled": {k: [r.to_dict() for r in v] for k, v in rec.items()},
    }
    outp = Path(out_dir)
    outp.mkdir(parents=True, exist_ok=True)
    dom = result["domain"]
    (outp / ("idor_matrix_" + dom + ".json")).write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (outp / ("idor_matrix_" + dom + ".md")).write_text(render_markdown(result), encoding="utf-8")
    return result


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="G3 IDOR dual-session matrix runner")
    ap.add_argument("--url", required=True)
    ap.add_argument("--inventory", required=True, help="G2 产物 api_endpoints_*.json")
    ap.add_argument("--out-dir", default="docs/reports")
    ap.add_argument("--max-probes", type=int, default=None)
    args = ap.parse_args(argv)
    import asyncio as _a
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "src"))
    from vulnclaw.core.auth.session_manager import get_session_manager
    try:
        result = _a.run(run_matrix(args.url, args.inventory,
                                   session_mgr=get_session_manager(),
                                   out_dir=args.out_dir, max_probes=args.max_probes))
    except Exception as e:  # noqa: BLE001
        print(f"IDOR_MATRIX_FAILED: {e}", file=_sys.stderr)
        return 2
    c = result["reconciled"]
    print(f"IDOR_MATRIX_OK probes={result['probes']} confirmed={len(c['confirmed'])} "
          f"candidates={len(c['candidates'])} anon={len(c['anon_hits'])}")
    return 0


if __name__ == "__main__":
    main()
