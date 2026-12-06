# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""G2 JS bundle API endpoint extractor: homepage -> JS bundles -> /api/ inventory -> reports.

产品化手工挖端点的流程（G2, 2026-12-05 IDOR 深化计划）：
1. GET 首页，抽 script/link 的 .js 引用；
2. 逐 bundle 下载（低并发、UA 标识 H1 句柄），正则抽 /api/ 字面量（模板串归一为 {X}）；
3. 写操作语义分类（写动作词典优先）-> G3 矩阵编排的优先级依据；
4. 产物落 docs/reports/api_endpoints_<domain>.json + .md（AGENTS.md：可重建报表放 docs/reports/）。

CLI:
    python scripts/extract_api_endpoints.py --url https://studio.arc.io/ --out-dir docs/reports

仅依赖 aiohttp（项目既有依赖）。失败 fail-closed 非零退出。
"""
from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 vulnclaw-H1-arcbbp")

SCRIPT_SRC_RE = re.compile(r"(?:src|href)=[" + chr(34) + chr(39) + "]([^" + chr(34) + chr(39) + "]+[.]js[^" + chr(34) + chr(39) + "]*)[" + chr(34) + chr(39) + "]", re.I)
API_PATH_RE = re.compile("[" + chr(34) + chr(39) + chr(96) + "](/api/[a-zA-Z0-9_\\-/{}\\.:$]+)[" + chr(34) + chr(39) + chr(96) + "]")
TEMPLATE_RE = re.compile("\\$\\{[^}]*\\}")

# 写操作/敏感动作词典（G3 矩阵编排的优先级依据）
WRITE_VERBS = (
    "write", "delete", "create", "push", "pull", "clone", "connect", "disconnect",
    "unlink", "cancel", "restart", "pause", "lease", "load", "save", "update",
    "batch", "import", "export", "invite", "share", "reset", "remove", "add",
)
READ_HINTS = ("list", "get", "usage", "status", "flags", "analytics", "repos", "threads", "apps", "me", "plan", "session", "config")


def classify(path: str) -> str:
    """端点语义分类：write / read / unknown。"""
    tail = path.rstrip("/").rsplit("/", 1)[-1].lower()
    for v in WRITE_VERBS:
        if v in tail:
            return "write"
    for h in READ_HINTS:
        if h in tail:
            return "read"
    return "unknown"


def extract_api_paths(js_text: str) -> Set[str]:
    """从 JS 源码抽 /api/ 字面量，模板串归一为 {X}。"""
    out: Set[str] = set()
    for m in API_PATH_RE.finditer(js_text or ""):
        raw = m.group(1)
        out.add(TEMPLATE_RE.sub("{X}", raw))
    return out


def extract_script_refs(html: str) -> List[str]:
    """从首页 HTML 抽 .js 引用（相对/绝对）。"""
    return [m.group(1) for m in SCRIPT_SRC_RE.finditer(html or "")]


def _js_url(base_url: str, ref: str) -> str:
    if ref.startswith(("http://", "https://")):
        return ref
    sp = urlsplit(base_url)
    if ref.startswith("//"):
        return f"{sp.scheme}:{ref}"
    if not ref.startswith("/"):
        base_dir = sp.path.rsplit("/", 1)[0]
        return f"{sp.scheme}://{sp.netloc}{base_dir}/{ref}"
    return f"{sp.scheme}://{sp.netloc}{ref}"


async def _fetch(session, url: str, timeout: int = 20):
    import aiohttp
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout),
                               headers={"User-Agent": UA}) as resp:
            return resp.status, await resp.text(errors="replace")
    except Exception:  # noqa: BLE001
        return 0, ""

async def collect_endpoints(base_url: str, *, max_bundles: int = 60,
                            concurrency: int = 6, timeout: int = 20) -> Dict:
    """主流程：首页 -> bundles -> 端点清单。返回结构化结果 dict。"""
    import aiohttp
    connector = aiohttp.TCPConnector(ssl=False, limit=concurrency)
    async with aiohttp.ClientSession(connector=connector) as session:
        status, html = await _fetch(session, base_url, timeout)
        if status != 200 or not html:
            raise RuntimeError(f"homepage fetch failed: status={status}")
        refs = extract_script_refs(html)
        if not refs:
            raise RuntimeError("no .js refs found in homepage HTML")
        sem = asyncio.Semaphore(concurrency)
        results: Dict[str, Tuple[int, str]] = {}

        async def _grab(ref: str) -> None:
            url = _js_url(base_url, ref)
            async with sem:
                st, body = await _fetch(session, url, timeout)
                results[ref] = (st, body)

        await asyncio.gather(*[_grab(r) for r in refs[:max_bundles]])

    bundle_hits: Dict[str, List[str]] = {}
    for ref, (st, body) in results.items():
        if st != 200 or not body:
            continue
        for ep in extract_api_paths(body):
            bundle_hits.setdefault(ep, []).append(ref)

    endpoints: Dict[str, dict] = {}
    for ep, srcs in bundle_hits.items():
        endpoints[ep] = {"kind": classify(ep), "sources": srcs}
    ordered = dict(sorted(endpoints.items(),
                          key=lambda kv: (0 if kv[1]["kind"] == "write" else 1, kv[0])))
    domain = urlsplit(base_url).netloc
    return {
        "target": base_url,
        "domain": domain,
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "bundles_total": len(refs),
        "bundles_fetched": sum(1 for st, _ in results.values() if st == 200),
        "endpoints": ordered,
        "counts": {
            "total": len(ordered),
            "write": sum(1 for v in ordered.values() if v["kind"] == "write"),
            "read": sum(1 for v in ordered.values() if v["kind"] == "read"),
            "unknown": sum(1 for v in ordered.values() if v["kind"] == "unknown"),
        },
    }


def render_markdown(result: Dict) -> str:
    """结果 -> markdown 报表（docs/reports/ 口径）。"""
    c = result["counts"]
    lines = [
        "# API 端点清单（JS bundle 提取）- " + result["target"],
        "",
        "- 生成时间: " + result["generated_at"] + "  ",
        "- bundles: " + str(result["bundles_fetched"]) + "/" + str(result["bundles_total"]) + "  ",
        "- 端点: total=" + str(c["total"]) + " write=" + str(c["write"])
        + " read=" + str(c["read"]) + " unknown=" + str(c["unknown"]),
        "",
        "| 端点 | 分类 | 来源 bundle |",
        "| --- | --- | --- |",
    ]
    for ep, meta in result["endpoints"].items():
        lines.append("| `" + ep + "` | " + meta["kind"] + " | " + ",".join(meta["sources"][:2]) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="JS bundle -> /api/ endpoint inventory")
    ap.add_argument("--url", required=True)
    ap.add_argument("--out-dir", default="docs/reports")
    ap.add_argument("--max-bundles", type=int, default=60)
    args = ap.parse_args(argv)
    try:
        result = asyncio.run(collect_endpoints(args.url, max_bundles=args.max_bundles))
    except Exception as e:  # noqa: BLE001
        print(f"EXTRACT_API_ENDPOINTS_FAILED: {e}", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    domain = result["domain"]
    json_path = out_dir / ("api_endpoints_" + domain + ".json")
    md_path = out_dir / ("api_endpoints_" + domain + ".md")
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(result), encoding="utf-8")
    c = result["counts"]
    print(f"EXTRACT_API_ENDPOINTS_OK total={c['total']} write={c['write']} out={json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
