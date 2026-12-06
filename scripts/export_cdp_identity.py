# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""G1 双会话身份导出：CDP 收割 cookie 文件 -> IDOR_ROLE_COOKIES_FILE 契约。

把 CDP 收割的单身份 cookie 快照（_runtime_cache/cookies/ 下 *.json，
格式 {url, harvested_at, account, cookies: [{name, value, domain, ...}]}）
合成为 IdentityMatrix._load_role_file 消费的角色文件：

    { "<domain>": { "identity_a": {...}, "identity_b": {...} } }

- identity_a 主身份通常由扫描器注入链路注册（default / burp_<domain> 角色），
  文件里同时落 identity_a 供人工核对与 idor_matrix（G3）直接编排；
- identity_b 是 _load_role_file 的硬契约键，缺失则第二身份不生效；
- domain 归一化：剥 scheme/端口/www 前缀，与 _load_role_file 的 clean 逻辑对齐；
- token 形凭据（Authorization / x-api-key / ...）按 identity_matrix._TOKEN_KEYS
  分离进 tokens 子字典，_load_role_file 会把 _TOKEN_KEYS 命中的键分流为 header。

CLI:
    python scripts/export_cdp_identity.py \
        --a _runtime_cache/cookies/studio.arc.io.acctA.json \
        --b _runtime_cache/cookies/studio.arc.io.acctB.json \
        --out _runtime_cache/idor_roles.json

零外网依赖；失败 fail-closed（缺文件/缺 cookies 键则非零退出并写明原因）。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

# 与 identity_matrix._TOKEN_KEYS 对齐（复制而非 import：脚本可独立运行）
TOKEN_KEYS = ("authorization", "x-api-key", "x-auth-token", "api-key")


def clean_domain(url_or_domain: str) -> str:
    """剥 scheme/端口/www 前缀，对齐 _load_role_file 的 clean 逻辑。"""
    s = str(url_or_domain or "").strip()
    if not s:
        return ""
    if "://" in s:
        s = urlsplit(s).netloc or s
    # 剥端口（IPv6 场景不在本脚本目标范围内）
    if s.count(":") == 1 and s.rsplit(":", 1)[1].isdigit():
        s = s.rsplit(":", 1)[0]
    s = s.lower().lstrip(".")
    if s.startswith("www."):
        s = s[4:]
    return s


def _is_token_key(name: str) -> bool:
    return str(name or "").strip().lower() in TOKEN_KEYS


def load_cdp_snapshot(path: str):
    """读 CDP 快照 -> (domain, cookies, tokens, warnings)。失败 raise ValueError。"""
    fp = Path(path)
    if not fp.exists():
        raise ValueError(f"snapshot not found: {path}")
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"snapshot parse failed: {path}: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"snapshot is not an object: {path}")
    cookies_list = data.get("cookies")
    if not isinstance(cookies_list, list) or not cookies_list:
        raise ValueError(f"snapshot has no cookies: {path}")
    dom = clean_domain(data.get("url") or "")
    warnings = []
    if not dom:
        # fail-closed: 无 url 字段则从 cookie domain 频次推断
        doms = {}
        for c in cookies_list:
            if isinstance(c, dict):
                d = clean_domain(str(c.get("domain") or "").lstrip("."))
                if d:
                    doms[d] = doms.get(d, 0) + 1
        if doms:
            dom = max(doms.items(), key=lambda kv: kv[1])[0]
            warnings.append(f"url missing; inferred domain from cookie domains: {dom}")
        else:
            raise ValueError(f"cannot infer domain from snapshot: {path}")
    cookies = {}
    tokens = {}
    for c in cookies_list:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        value = c.get("value")
        if not name or value is None:
            warnings.append(f"skip malformed cookie entry in {path}: {name!r}")
            continue
        val = str(value)
        if _is_token_key(name):
            tokens[name] = val
        else:
            cookies[name] = val
    if not cookies and not tokens:
        raise ValueError(f"snapshot yields zero usable credentials: {path}")
    return dom, cookies, tokens, warnings


def build_role_file(a_path, b_path, extra_roles=None):
    """两个 CDP 快照 -> 契约格式角色文件。跨 domain 快照各自成键。"""
    warnings = []
    dom_a, cookies_a, tokens_a, w_a = load_cdp_snapshot(a_path)
    warnings.extend(w_a)
    dom_b, cookies_b, tokens_b, w_b = load_cdp_snapshot(b_path)
    warnings.extend(w_b)
    out = {}

    def _entry(cookies, tokens):
        entry = {}
        if cookies:
            entry["cookies"] = dict(cookies)
        if tokens:
            entry["tokens"] = dict(tokens)
        return entry

    if dom_a == dom_b:
        out[dom_a] = {
            "identity_a": _entry(cookies_a, tokens_a),
            "identity_b": _entry(cookies_b, tokens_b),
        }
    else:
        # 跨域：B 域键同时落 identity_b 兜底（_load_role_file 只消费目标域 identity_b）
        out[dom_a] = {"identity_a": _entry(cookies_a, tokens_a)}
        out[dom_b] = {
            "identity_a": _entry(cookies_b, tokens_b),
            "identity_b": _entry(cookies_b, tokens_b),
        }
    if extra_roles:
        for dom, roles in (extra_roles or {}).items():
            clean = clean_domain(dom)
            cur = out.setdefault(clean, {})
            for rk, rv in (roles or {}).items():
                cur[rk] = rv
    return out, warnings


def main(argv=None):
    ap = argparse.ArgumentParser(description="CDP cookie snapshots -> IDOR_ROLE_COOKIES_FILE role file")
    ap.add_argument("--a", required=True, help="identity A CDP snapshot json")
    ap.add_argument("--b", required=True, help="identity B CDP snapshot json")
    ap.add_argument("--out", required=True, help="output role file json")
    args = ap.parse_args(argv)
    try:
        roles, warnings = build_role_file(args.a, args.b)
    except ValueError as e:
        print(f"EXPORT_CDP_IDENTITY_FAILED: {e}", file=sys.stderr)
        return 2
    for w in warnings:
        print(f"warn: {w}", file=sys.stderr)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(roles, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"EXPORT_CDP_IDENTITY_OK domains={list(roles.keys())} out={args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())