#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""出站适配器：把 vulnclaw 的 MCP 工具面导出成**外部 agent 可直接消费**的工具清单。

存在理由（PentAGI 类外部 agent 的第一步）
------------------------------------------
外部 agent 决定"能不能调、该怎么调"时，唯一可信的输入是**工具清单 + 每把工具的真实危险度**。
手工维护的清单必然漂移（本项目历史上"声明≠现实"的事故已多次）=> 本脚本**只从源码事实生成**，
不读任何人工清单：

  1. 工具注册表        —— MCPJsonRpcHandler._tools（name / description / inputSchema /
                          annotations），与运行时 tools/list **逐字一致**；
  2. 分发映射          —— AST 解析 _handle_tools_call，拿到"工具名 -> 处理函数"；
                          **AST 而不是正则**：正则漏一个分支就静默少一个工具；
  3. 处理函数源码      —— AST 扫描每个处理函数实际引用的名字，据此判
                          scope 执法 / 发包 / danger_guard / 配置闸；
  4. danger_guard 台账 —— 直接读 danger_guard.DANGEROUS_OPS 与 TOOL_DANGER_PROFILES；
  5. 间接闸门站点      —— 有些工具自己不过闸门，而是把活交给下层模块（exploit.verify ->
                          core/exploit_verify.py；verify.gateway -> verification_gateway.py；
                          burp.* -> ai/tools CLITool；engine.run/code.audit -> tool_registry）。
                          这些**逐条到目标文件里验证** sentinel 字面存在；验证不到就如实标
                          unverified，绝不写成"已受控"。

产出（确定性：无时间戳、无绝对路径、稳定排序 => 可入库并被新鲜度守卫比对）
--------------------------------------------------------------------------
  · 默认写 docs/reports/MCP_TOOL_EXPORT.md（人读 + 机器可解析的 JSON Schema 代码块）
  · --json-out PATH 另写一份纯 JSON（外部 agent 直接 load）
  · --print 打到 stdout

用法（仓库根目录）：
    python scripts/export_mcp_manifest.py
    python scripts/export_mcp_manifest.py --json-out _runtime_cache/mcp_manifest.json
    python scripts/export_mcp_manifest.py --print
"""
from __future__ import annotations

import argparse
import ast
import inspect
import json
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

#: 模块级输出路径（与 scripts/ 下其它生成器的 OUT 约定一致 => 生成物新鲜度守卫可重定向）
OUT = ROOT / "docs" / "reports" / "MCP_TOOL_EXPORT.md"

MCP_SERVER_FILE = SRC / "vulnclaw" / "core" / "mcp_server.py"

#: 分类口径（**互斥**，每把工具恰好落一格）
CATEGORY_LOCAL = "read_only_local"
CATEGORY_INTEL = "third_party_lookup"
CATEGORY_TRAFFIC = "sends_real_traffic"

#: 判定"会真实发包"的源码记号。这些是处理函数里**真出现过**的调用/字面，不是猜测的名字：
#: shared_session_lease = 拿共享 HTTP 会话；run_engine = 直调引擎；
#: ReActAgent / BrowserAIAgent = 自主 agent 循环；aiohttp = 裸 HTTP 客户端；
#: execute_tool = 交给 ai.tools 的工具层（Burp / 外部二进制）。
_EGRESS_TOKENS: Tuple[str, ...] = (
    "shared_session_lease", "run_engine", "ReActAgent", "BrowserAIAgent",
    "aiohttp", "execute_tool",
)

#: 处理函数里出现这些记号 => 出的是**第三方情报源**而不是目标本身。
_INTEL_TOKENS: Tuple[str, ...] = ("intel_host_of", "shodan", "censys", "fofa", "intel")

#: 出网交接表：工具**自己源码里看不出**发包，但把活交给了别的模块/事件消费者。
#: 每条 = (工具名, 模式, 相对源码路径, sentinel 字面, 人读说明)。
#:   mode:
#:     direct          —— 处理函数自己就发（本表只登记"源码里不直观"的那些）
#:     indirect        —— 交给下游模块/后台 worker，逐条核对 sentinel 是否真在
#:     conditional     —— 只在显式开关为真时才发（默认不发）
#: **每一条都必须现场核对 sentinel 字面存在**：核对不到 => 该条不计入"会发包"，
#: 而是进 egress_unverified，清单里如实写"无法确认"。宁可漏报"会发包"也不能凭空
#: 断言"不发包" —— 后者会让外部 agent 以为安全。
#: touches_target 是这张表里**最关键的布尔**：它区分"打授权目标"（外部 agent 要负责任）
#: 与"打第三方情报源/代码托管"（花 API 配额、但不产生攻击流量）。写错这一个字段，
#: 外部 agent 的决策就会错一档，所以每个站点都必须写清 why。
_EGRESS_SITES: Tuple[Tuple[str, str, str, str, str, bool], ...] = (
    ("scan.start", "indirect", "vulnclaw/core/mcp_server.py",
     "async def scan_worker",
     "scan.start 只发布事件；后台 scan_worker 消费后跑 run_v100_scan（真实扫描目标）", True),
    ("scan.start", "indirect", "vulnclaw/core/mcp_server.py",
     "run_v100_scan(",
     "scan_worker 里确实调用 run_v100_scan", True),
    ("scan.deep_remote", "indirect", "vulnclaw/ai/remote_agents.py",
     "async def delegate_deep",
     "把目标交给远程 AI Agent 执行，发包发生在远端", True),
    ("verify.gateway", "conditional", "vulnclaw/core/verification_gateway.py",
     "async def _probe_one",
     "probe=True 时对目标重放请求（探测级）", True),
    ("verify.gateway", "conditional", "vulnclaw/core/verification_gateway.py",
     "async def _blind_repro_one",
     "blind_repro=True 时独立重打目标（探测级）", True),
    ("http.probe", "indirect", "vulnclaw/core/http_client.py",
     "def _http2_request",
     "http.probe 走 http_client._http2_request 真发请求（默认 HTTP_PROBE_ENABLED=0 关闭）", True),
    ("intel.lookup", "conditional", "vulnclaw/modules/intelligence/shodan_client.py",
     "class ShodanClient",
     "查第三方情报源（Shodan/Censys/FOFA）：出网但**不碰授权目标**", False),
    ("code.audit", "conditional", "vulnclaw/runners/code_audit_runner.py",
     "clone",
     "repo 传 Git URL 时会 clone（出网到代码托管方，**不是**攻击目标）", False),
)

#: 间接闸门站点：工具自己不调 guard，活交给下层模块。
#: 每条 = (工具名, 相对源码路径, **锚点符号**, 期望出现在锚点**体内**的 gate sentinel,
#:         归属 op, **处理函数里必须出现的入口符号**)。
#:
#: ⚠️ 为什么必须"锚点体内"而不是"文件里存在"（2026-10-18 实测踩到的假保证）：
#:   第一版只检查 sentinel 是否在**整个文件**里出现过。ai/tools.py 里
#:   `guard.require_tool_approval(` 确实存在 —— 但它在 **CLITool.execute**（外部二进制
#:   那一支）里；而 burp.scan 走的是 **BurpIssuesTool.execute**，那个类**根本没有闸门**。
#:   于是清单把"没闸门的工具"标成了"受 danger_guard 控制" —— 这是最坏的一类错：
#:   外部 agent 据此会以为利用行为被拦住了。
#:   修法：锚定到**真正执行这条工具的那个函数/类**，只在它的体内找 sentinel。
#:   核不到就如实标 unproven（"闸门不在本路径上"），绝不升格成"已受控"。
#: 每条 = (工具名, 相对源码路径, **锚点**(闸门所在符号), gate sentinel, 归属 op,
#:         **entry**(处理函数实际调用的入口符号))。
#:
#: 两个符号是**两层**，不必同名：
#:   anchor —— 闸门写在哪个函数/类里（要打开并搜索的正是它）；
#:   entry  —— 处理函数真的调用了什么（证明这条工具走到那一层）。
#: 混成一个符号行不通：exploit.verify 调 safe_verify_vulnerability，
#: 而闸门写在内层 _auto_exploit —— 拿任一个单独当判据都会得出错误结论。
#:
#: 锚点前的注释是**踩过的坑**，别删：改错锚点会让"有闸门"变"没闸门"，
#: 或拿整个大类去搜 sentinel 得到"碰巧命中"，两种都会写出假保证。
_INDIRECT_GATES: Tuple[Tuple[str, str, str, str, str, str], ...] = (
    # 锚点必须是 _auto_exploit（真正过闸那一层），不是外层包装
    # safe_verify_vulnerability —— 后者只转调，闸门不在它体内。
    ("exploit.verify", "vulnclaw/core/exploit_verify.py",
     "async def _auto_exploit", 'guard.require_approval("exploit_verify"',
     "exploit_verify", "safe_verify_vulnerability"),
    ("verify.gateway", "vulnclaw/core/verification_gateway.py",
     "async def _blind_repro_one", 'guard.require_approval("blind_repro"', "blind_repro",
     "run_gateway"),
    # Burp 两把 tool 各是独立类，闸门只在 Intruder 的那个类里有；
    # 拿整个 ai/tools.py 搜 sentinel 会把 BurpIssuesTool 也标成受控（假保证，已修）。
    ("burp.scan", "vulnclaw/ai/tools.py",
     "class BurpIssuesTool", "require_tool_approval(", "tool-level(DANGER profiles)",
     "execute_tool"),
    ("burp.intruder", "vulnclaw/ai/tools.py",
     "class BurpIntruderTool", "require_tool_approval(", "tool-level(DANGER profiles)",
     "execute_tool"),
    # run_engine / run_code_audit 都**不**经过 tool_registry 的门（实测：体内无 sentinel）。
    # 保留条目是为了让清单显式写"这条路径上没有闸门"，而不是悄悄不写。
    ("engine.run", "vulnclaw/core/scanner.py",
     "async def run_engine", "require_tool_approval(", "tool-level(DANGER profiles)",
     "run_engine"),
    ("code.audit", "vulnclaw/runners/code_audit_runner.py",
     "async def run_code_audit", "require_tool_approval(", "tool-level(DANGER profiles)",
     "run_code_audit"),
    # ReActAgent 的闸门在 _execute（工具分发处）；锚点必须精确到那一层，
    # 否则拿整个 78KB 的类去搜 sentinel 只会得到"碰巧命中"。
    ("scan.deep", "vulnclaw/ai/dispatcher.py",
     "async def _execute", "guard.require_approval(_op", "tool-level(DANGER profiles)",
     "ReActAgent"),
)


# ============================================================
# 源码事实采集
# ============================================================

def _load_handler_class():
    """导入真实处理器类（只建对象，不启动服务、不发请求）。"""
    from vulnclaw.core.mcp_server import MCPJsonRpcHandler, ScanEventBus
    return MCPJsonRpcHandler, ScanEventBus


def _dispatch_map(tree: ast.AST) -> Dict[str, str]:
    """AST 解析 `_handle_tools_call` 里的 tool_name == "x" -> self._tool_y(...)。

    ⚠️ 必须同时接受 **AsyncFunctionDef**：`_handle_tools_call` 是 async 方法，
    只匹配 ast.FunctionDef 会得到**空分发表**（实测踩过：21 把工具全部 dispatch_unmapped、
    分类全部退化成"只读"，清单看起来"没有一把工具会发包" —— 这是**假安全**，
    比没有清单更坏）。
    """
    out: Dict[str, str] = {}
    fn_types = (ast.FunctionDef, ast.AsyncFunctionDef)
    for node in ast.walk(tree):
        if not (isinstance(node, fn_types) and node.name == "_handle_tools_call"):
            continue
        for sub in ast.walk(node):
            if not isinstance(sub, ast.If):
                continue
            test = sub.test
            if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                    and test.left.id == "tool_name"):
                continue
            names = [c.value for c in test.comparators
                     if isinstance(c, ast.Constant) and isinstance(c.value, str)]
            if not names:
                continue
            target = ""
            for call in ast.walk(ast.Module(body=sub.body, type_ignores=[])):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute):
                    if call.func.attr.startswith("_tool_"):
                        target = call.func.attr
                        break
            for name in names:
                out[name] = target
    return out


def _handler_refs(cls, method_name: str) -> List[str]:
    """处理函数体里**实际引用**的名字集合（AST：Name.id + Attribute.attr）。"""
    if not method_name:
        return []
    try:
        src = inspect.getsource(getattr(cls, method_name))
        tree = ast.parse(textwrap.dedent(src))
    except Exception:  # noqa: BLE001 - 取不到源码 => 空集（分类会如实降级）
        return []
    names: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
    return names


def _literal_ops(method_name: str, cls) -> List[str]:
    """从处理函数源码里抽 require_approval("op" / require_tool_approval("tool" 的字面实参。"""
    if not method_name:
        return []
    try:
        src = inspect.getsource(getattr(cls, method_name))
    except Exception:  # noqa: BLE001 - 取不到源码 => 不臆造闸门
        return []
    ops: List[str] = []
    for marker in ("require_approval(", "require_tool_approval("):
        idx = 0
        while True:
            pos = src.find(marker, idx)
            if pos < 0:
                break
            idx = pos + len(marker)
            rest = src[idx:idx + 90]
            quote = rest[:1]
            if quote in ("'", '"'):
                end = rest.find(quote, 1)
                if end > 1:
                    ops.append(rest[1:end])
    return ops


def _settings_attr_refs(method_name: str, cls) -> List[str]:
    """只取 `settings.X` 形态的属性访问（**不是**同名局部变量）。

    ⚠️ 实测踩过：拿处理函数里出现的所有 Name/Attribute 去和 settings 字段名求交集，
    会把局部变量 `target` / `timeout` / `debug` 也算成"配置闸" —— 于是一把
    完全不读配置的工具被标成"默认关闭"，清单直接说假话。必须限定为
    `<settings对象>.字段` 这个 AST 形状。
    """
    if not method_name:
        return []
    try:
        src = inspect.getsource(getattr(cls, method_name))
        tree = ast.parse(textwrap.dedent(src))
    except Exception:  # noqa: BLE001 - 取不到源码 => 空集（不臆造配置闸）
        return []
    owners = {"settings", "_settings", "_st"}
    out: List[str] = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id in owners):
            out.append(node.attr)
    return out


def _settings_gates(method_name: str, cls) -> List[Dict[str, Any]]:
    """处理函数读到的 settings.<字段> + 其**当前默认值**（外部 agent 需要知道
    "默认配置下这把工具是不是真能用"）。"""
    from vulnclaw.config.settings import settings
    fields = getattr(type(settings), "model_fields", {}) or {}
    out: List[Dict[str, Any]] = []
    for name in sorted(set(_settings_attr_refs(method_name, cls))):
        if name not in fields:
            continue
        default = fields[name].default
        try:
            json.dumps(default)
            shown: Any = default
        except (TypeError, ValueError):
            shown = str(default)
        out.append({"setting": name, "default": shown,
                    "enabled_by_default": bool(default)})
    return out


def _file_cache() -> Dict[str, str]:
    """一次性把所有被核对的源文件读进内存（同一进程内多次核对不重复 IO）。"""
    cache = getattr(_file_cache, "_cache", None)
    if cache is None:
        cache = {}
        _file_cache._cache = cache  # type: ignore[attr-defined]
    return cache


def _read_src(rel: str) -> str:
    cache = _file_cache()
    if rel not in cache:
        try:
            cache[rel] = (SRC / rel).read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - 读不到 => 空串 => 核对必然为 False（如实降级）
            cache[rel] = ""
    return cache[rel]


def _anchor_body(rel: str, anchor: str) -> str:
    """取**锚点符号的完整源码段**（含嵌套定义），而不是整个文件。

    锚点形如 `async def x` / `def x` / `class X`。

    ⚠️ 必须走 **AST**，不能按缩进切（2026-10-18 实测踩到）：
    多行签名的闭合括号常常回到第 0 列，例如

        async def _blind_repro_one(
            f: dict, session, ...
        ) -> None:

    按缩进切会在 `)` 那一行就断掉，函数体里真正的
    `guard.require_approval("blind_repro", ...)` 根本进不了搜索范围 ⇒
    一个**确实有闸门**的工具被误报成"无保护"。反过来也可能切太宽。
    AST 用 lineno/end_lineno 取范围，签名跨多少行都无所谓。
    """
    text = _read_src(rel)
    if not text or not anchor:
        return ""
    # 锚点前缀可能是 "async def" / "def" / "class" —— 必须整体识别，
    # 否则 "async def x" 会被切成 kind="async"、name="def x"（永远匹配不到）。
    want_class = anchor.startswith("class ")
    want_async = anchor.startswith("async def ")
    name = anchor.split()[-1] if not want_class else anchor[len("class "):].strip()
    if not name:
        return ""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ""
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if node.name != name:
            continue
        if want_class != isinstance(node, ast.ClassDef):
            continue
        if not want_class and isinstance(node, ast.AsyncFunctionDef) != want_async:
            continue
        end = getattr(node, "end_lineno", None)
        if not end:
            continue
        return "\n".join(text.splitlines()[node.lineno - 1:end])
    return ""


def _verify_indirect(tool: str, refs: List[str]) -> Tuple[List[Dict[str, Any]],
                                                          List[Dict[str, Any]]]:
    """核对间接闸门：返回 (证据齐全可断言"受控"的, 证据不全的)。

    判定要求**两条同时成立**：
      ① gate_in_anchor —— sentinel 出现在**锚点符号的体内**（闸门真的在这条执行路径上）；
      ② path_reached   —— 处理函数源码里引用了通往该锚点的入口符号
                          （execute_tool / run_engine / run_code_audit / ReActAgent …）。
    只满足一条 ⇒ 进 unproven，清单里写明缺哪一条，**不计入** danger_guard_gated。
    """
    verified: List[Dict[str, Any]] = []
    unproven: List[Dict[str, Any]] = []
    refset = set(refs or [])
    for name, rel, anchor, sentinel, op, entry in _INDIRECT_GATES:
        if name != tool:
            continue
        body = _anchor_body(rel, anchor)
        gate_in_anchor = bool(body) and sentinel in body
        # 路径证据：处理函数源码里必须出现通往下层的**那个入口符号**。
        path_reached = bool(entry) and entry in refset
        row = {
            "gate_op": op,
            "site": rel,
            "anchor": anchor,
            "sentinel": sentinel,
            "entry_symbol": entry,
            "anchor_body_found": bool(body),
            "gate_in_anchor_body": gate_in_anchor,
            "path_reached": path_reached,
            "verified_how": ("闸门出现在执行路径锚点体内"
                             if gate_in_anchor and path_reached
                             else "闸门不在本工具的静态执行路径上，或路径未证实"),
        }
        (verified if (gate_in_anchor and path_reached) else unproven).append(row)
    return verified, unproven


def _verify_egress(tool: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """核对出网交接表：返回 (已核对的站点, 核对不到的站点)。

    核对规则：sentinel 必须字面出现在该源文件里。核对不到 = "无法确认"，**不等于**
    "确认不发包" —— 调用方必须把它们分开呈现。
    """
    ok: List[Dict[str, Any]] = []
    bad: List[Dict[str, Any]] = []
    for name, mode, rel, sentinel, note, hits_target in _EGRESS_SITES:
        if name != tool:
            continue
        present = sentinel in _read_src(rel)
        row = {"mode": mode, "site": rel, "sentinel": sentinel,
               "why": note, "touches_target": hits_target, "verified_present": present}
        (ok if present else bad).append(row)
    return ok, bad


def _danger_catalog() -> Dict[str, Any]:
    """读 danger_guard 的权威台账（只读，不实例化门卫、不改状态）。"""
    from vulnclaw.core import danger_guard as dg
    return {
        "modes": ["deny", "prompt", "allow"],
        "default_mode": "deny",
        "ops": {k: v for k, v in sorted(getattr(dg, "DANGEROUS_OPS", {}).items())},
        "tool_profiles": {k: dict(v) for k, v in
                          sorted(getattr(dg, "TOOL_DANGER_PROFILES", {}).items())},
        "how_to_allow": "DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=op1,op2（CLI: --dangerous）",
    }


# ============================================================
# 分类
# ============================================================

def classify(refs: List[str], annotations: Dict[str, Any], ops: List[str],
             indirect: List[Dict[str, Any]], indirect_unproven: List[Dict[str, Any]],
             egress_ok: List[Dict[str, Any]],
             egress_unverified: List[Dict[str, Any]]) -> Dict[str, Any]:
    """把源码事实折成外部 agent 需要的三件事：会不会发包 / 被谁拦 / 默认能不能用。"""
    refset = set(refs)
    egress_hits = sorted(refset & set(_EGRESS_TOKENS))
    intel_hits = sorted({t for t in _INTEL_TOKENS if t in refset}
                        | {t for t in refset if "intel" in t.lower()})

    # 只有"处理函数里直接出现出网调用"或"交接站点核对通过"才算真的会碰目标。
    # 核对不到的站点**不**升格（否则任何写错的 sentinel 都会让分类漂移），
    # 但会进 egress_unverified，由清单如实呈现"无法确认"。
    direct_egress = bool(set(egress_hits) & set(_EGRESS_TOKENS))
    handed_off = [r for r in egress_ok if r["mode"] in ("indirect", "conditional")]
    hits_target = bool([r for r in handed_off if r["touches_target"]])
    touches_target = direct_egress or hits_target
    intel_like = bool(intel_hits) or bool(handed_off) or annotations.get("openWorldHint")

    # 三分类互斥口径（priority 从上到下）：
    #   1) 打授权目标（直接出网 or 已核对的交接站点 touches_target=True）
    #   2) 会出网但只打第三方（情报源 / 代码托管）—— 花你的 API 配额，不产生攻击流量
    #   3) 完全不出网
    if touches_target:
        category = CATEGORY_TRAFFIC
    elif intel_like:
        category = CATEGORY_INTEL
    else:
        category = CATEGORY_LOCAL

    return {
        "category": category,
        "category_why": {
            "egress_tokens_in_handler": egress_hits,
            "intel_tokens_in_handler": intel_hits,
            "declared_openWorldHint": bool(annotations.get("openWorldHint")),
            "declared_destructiveHint": bool(annotations.get("destructiveHint")),
            "declared_readOnlyHint": bool(annotations.get("readOnlyHint")),
        },
        "touches_target": touches_target,
        "egress_verified": egress_ok,
        "egress_unverified": egress_unverified,
        "danger_guard_ops_in_handler": ops,
        "danger_guard_ops_indirect": indirect,          # 闸门 + 路径双证
        "danger_guard_unproven": indirect_unproven,     # 只有一半证据
        "danger_guard_gated": bool(ops or indirect),
    }


def _scope_enforcement(refs: List[str], egress_ok: List[Dict[str, Any]]) -> Dict[str, Any]:
    """scope 执法 —— 依据是**处理函数里真实出现的调用**，不是文档承诺。

    level（MCP 层，取最高强度的一档）：
      allowlist_enforced —— 直接调 _assert_target_in_scope（ALLOWED_SCOPE，fail-closed）；
      scheme_only        —— 只做 _normalize_target_url（http/https 校验，**不拦越界域**）；
      none               —— 处理函数里两者都没有。

    transport_layer_scope（**独立维度**，不并进 level）：
      请求是否经 http_client 发出 ⇒ 受该连接池挂的 `_scope_guard` 事件钩子约束
      （http_client.py:149 / :695；重定向落点同源）。
      WHY 必须单列：这是**两套不同的执法层**。
      `verify.gateway` MCP 层零校验、但走 http_client ⇒ 有 HTTP 层兜底；
      而"有兜底"**不等于**"MCP 层白名单"—— 白名单是 fail-closed 的显式拒绝，
      HTTP 钩子是请求发出时的事后拦截，语义与错误形态都不同。压成一档，
      外部 agent 就会误判"我传什么都会被拦"。
    """
    refset = set(refs)
    if "_assert_target_in_scope" in refset:
        level, detail = ("allowlist_enforced",
                         "调用 _assert_target_in_scope（ALLOWED_SCOPE 白名单，fail-closed）")
    elif "_normalize_target_url" in refset:
        level, detail = ("scheme_only",
                         "只做 _normalize_target_url（http/https scheme 校验）；"
                         "**不过** ALLOWED_SCOPE 白名单")
    else:
        level, detail = ("none", "处理函数不校验入参目标域（目标来自本地上传物/参数组合）")

    uses_shared_session = "shared_session_lease" in refset
    sentinels = [g.get("sentinel", "") for g in egress_ok if g.get("verified_present")]
    http_layer = uses_shared_session or any(
        s.startswith("async def _") or s == "def _http2_request" for s in sentinels)
    return {
        "level": level,
        "detail": detail,
        "transport_layer_scope": bool(http_layer),
        "transport_layer_detail": (
            "请求经 http_client 发出 ⇒ 受该层 _scope_guard 事件钩子约束"
            if http_layer else
            "无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）"),
    }


def build_manifest() -> Dict[str, Any]:
    """构造完整清单（确定性：排序固定、无时间戳、无绝对路径）。"""
    handler_cls, bus_cls = _load_handler_class()
    handler = handler_cls(bus_cls())          # 只建对象：注册表在 __init__ 里，无副作用
    tools_registry = dict(handler._tools)

    tree = ast.parse(MCP_SERVER_FILE.read_text(encoding="utf-8", errors="replace"))
    dispatch = _dispatch_map(tree)

    entries: List[Dict[str, Any]] = []
    for name in sorted(tools_registry):
        meta = tools_registry[name]
        method = dispatch.get(name, "")
        refs = _handler_refs(handler_cls, method)
        annotations = dict(meta.get("annotations") or {})
        ops = _literal_ops(method, handler_cls)
        indirect, indirect_unproven = _verify_indirect(name, refs)
        egress_ok, egress_bad = _verify_egress(name)
        entries.append({
            "name": name,
            "description": meta.get("description", ""),
            "inputSchema": meta.get("inputSchema", {}),
            "annotations": annotations,
            "handler": method,
            "dispatch_mapped": bool(method),
            "scope_enforcement": _scope_enforcement(refs, egress_ok),
            "settings_gates": _settings_gates(method, handler_cls),
            "classification": classify(refs, annotations, ops, indirect,
                                       indirect_unproven, egress_ok, egress_bad),
        })

    summary = {
        "tools_total": len(entries),
        "by_category": {
            CATEGORY_LOCAL: sum(1 for e in entries
                               if e["classification"]["category"] == CATEGORY_LOCAL),
            CATEGORY_INTEL: sum(1 for e in entries
                               if e["classification"]["category"] == CATEGORY_INTEL),
            CATEGORY_TRAFFIC: sum(1 for e in entries
                                 if e["classification"]["category"] == CATEGORY_TRAFFIC),
        },
        "danger_guard_gated": sum(1 for e in entries
                                 if e["classification"]["danger_guard_gated"]),
        "danger_guard_unproven_gates": sum(
            len(e["classification"]["danger_guard_unproven"]) for e in entries),
        "egress_unverified_sites": sum(
            len(e["classification"]["egress_unverified"]) for e in entries),
        "scope_allowlist_enforced": sum(1 for e in entries
                                        if e["scope_enforcement"]["level"] == "allowlist_enforced"),
        "scope_scheme_only": sum(1 for e in entries
                                 if e["scope_enforcement"]["level"] == "scheme_only"),
        "scope_transport_layer": sum(1 for e in entries
                                     if e["scope_enforcement"]["transport_layer_scope"]),
        "scope_none": sum(1 for e in entries if e["scope_enforcement"]["level"] == "none"),
        "dispatch_unmapped": [e["name"] for e in entries if not e["dispatch_mapped"]],
        "config_gated_tools": [e["name"] for e in entries if e["settings_gates"]],
        "disabled_by_default": [
            e["name"] for e in entries
            if any(not g["enabled_by_default"] for g in e["settings_gates"])
        ],
    }
    return {
        "manifest_version": 1,
        "generated_by": "scripts/export_mcp_manifest.py",
        "source_of_truth": "src/vulnclaw/core/mcp_server.py（注册表）+ 各处理函数源码（行为）",
        "purpose": ("供外部 agent（PentAGI 类）判断每把工具是否可调、是否真实发包、"
                    "是否被 danger_guard 限制"),
        "honesty_rules": [
            "分类只从源码事实推导（AST + 字面核对），不读任何人工维护的危险度清单",
            "间接闸门逐条到目标文件核对 sentinel；核对不到标 danger_guard_unverified，绝不写成已受控",
            "scope_enforcement 分四档（白名单 / 仅 scheme / HTTP层兜底 / 不校验），不说「已校验」就完事",
            "本清单不含时间戳、不含绝对路径 => 同一棵树必得同一份清单（可入库、可被新鲜度守卫比对）",
        ],
        "summary": summary,
        "danger_catalog": _danger_catalog(),
        "tools": entries,
    }


# ============================================================
# 渲染
# ============================================================

#: 反引号（字符常量化：避免在源码里层层转义）
BT = chr(96)

_CATEGORY_LABEL = {
    CATEGORY_LOCAL: "只读/本地（不出网）",
    CATEGORY_INTEL: "第三方情报查询（不碰授权目标）",
    CATEGORY_TRAFFIC: "**真实发包**（对目标产生流量）",
}
_SCOPE_LABEL = {
    "allowlist_enforced": "ALLOWED_SCOPE 白名单（fail-closed）",
    "scheme_only": "仅 scheme 校验（**不过白名单**）",
    "none": "不校验目标域",
}


def _yn(v: Any) -> str:
    return "是" if v else "否"


def render_markdown(manifest: Dict[str, Any]) -> str:
    s = manifest["summary"]
    lines: List[str] = []
    a = lines.append
    a("# MCP 工具清单（外部 agent 消费用）")
    a("")
    a("> 本文件由 " + BT + "scripts/export_mcp_manifest.py" + BT
      + " **从源码事实生成**，请勿手改。")
    a("> 重新生成：" + BT + "python scripts/export_mcp_manifest.py" + BT)
    a("")
    a("## 这份清单解决什么问题")
    a("")
    a("外部 agent（PentAGI 类）接入 vulnclaw 时，必须先回答三个问题：")
    a("**这把工具会不会真的对目标发包？谁在拦它？默认配置下它能不能用？**")
    a("本清单把答案写成机器可读的事实，而不是「文档里说有闸门」。")
    a("")
    a("### 口径与诚实规则")
    a("")
    for rule in manifest["honesty_rules"]:
        a("- " + rule)
    a("")
    a("## 总览")
    a("")
    a("- 工具总数：**" + str(s["tools_total"]) + "**")
    a("- 只读/本地：**" + str(s["by_category"][CATEGORY_LOCAL]) + "**；"
      "第三方情报查询：**" + str(s["by_category"][CATEGORY_INTEL]) + "**；"
      "**真实发包：" + str(s["by_category"][CATEGORY_TRAFFIC]) + "**")
    a("- 受 danger_guard 限制：**" + str(s["danger_guard_gated"]) + "**"
      "（另有 " + str(s["danger_guard_unproven_gates"]) + " 处间接闸门只有一半证据，"
      "见各工具详情里的 ⚠️ 项）")
    a("- scope 执法（MCP 层，处理函数里真实出现的调用）：白名单 **"
      + str(s["scope_allowlist_enforced"]) + "** ／ 仅 scheme **"
      + str(s["scope_scheme_only"]) + "** ／ 不校验 **"
      + str(s["scope_none"]) + "**")
    a("- 其中 **" + str(s["scope_transport_layer"]) + "** 把工具的请求经 "
      + BT + "http_client" + BT + " 发出 ⇒ 另受该层 " + BT + "_scope_guard" + BT
      + " 事件钩子约束（**独立维度**，不等于 MCP 白名单）")
    a("- 默认配置下不可用：" + (", ".join(s["disabled_by_default"]) or "（无）"))
    a("")
    a("### 一览表")
    a("")
    a("| 工具 | 分类 | 碰目标 | danger_guard | scope 执法 | 默认可用 |")
    a("|---|---|---|---|---|---|")
    for e in manifest["tools"]:
        c = e["classification"]
        gated = "否"
        if c["danger_guard_gated"]:
            gated = "是" + ("（另有未证实项）" if c["danger_guard_unproven"] else "")
        enabled = "否 ⛔" if any(not g["enabled_by_default"] for g in e["settings_gates"]) else "是"
        a("| " + BT + e["name"] + BT + " | " + _CATEGORY_LABEL[c["category"]]
          + " | " + _yn(c["touches_target"]) + " | " + gated
          + " | " + _SCOPE_LABEL[e["scope_enforcement"]["level"]]
          + " | " + enabled + " |")
    a("")
    a("## 逐工具详情（含 JSON Schema）")
    a("")
    for e in manifest["tools"]:
        c = e["classification"]
        a("### " + BT + e["name"] + BT)
        a("")
        a(e["description"])
        a("")
        a("- **分类**：" + _CATEGORY_LABEL[c["category"]])
        a("- **处理函数**：" + BT + (e["handler"] or "（分发映射缺失）") + BT
          + "（分发映射" + ("已" if e["dispatch_mapped"] else "**未**") + "命中）")
        a("- **scope 执法（MCP 层）**：" + _SCOPE_LABEL[e["scope_enforcement"]["level"]]
          + " —— " + e["scope_enforcement"]["detail"])
        a("- **scope 执法（HTTP 层）**："
          + ("有" if e["scope_enforcement"]["transport_layer_scope"] else "无")
          + " —— " + e["scope_enforcement"]["transport_layer_detail"])
        if c["danger_guard_ops_in_handler"]:
            a("- **danger_guard（处理函数内直接过闸）**："
              + "、".join(BT + o + BT for o in c["danger_guard_ops_in_handler"]))
        for g in c["danger_guard_ops_indirect"]:
            a("- **danger_guard（间接，锚点体内已核对）**：" + BT + g["gate_op"] + BT
              + " @ " + BT + g["site"] + BT + " · " + BT + g["anchor"] + BT)
        for g in c["danger_guard_unproven"]:
            a("- ⚠️ **无 danger_guard 证据**：" + BT + g["gate_op"] + BT + " @ "
              + BT + g["site"] + BT + " · " + BT + g["anchor"] + BT
              + "（锚点体内"
              + ("**有**" if g["gate_in_anchor_body"] else "**没有**")
              + "闸门 sentinel " + BT + g["sentinel"] + BT
              + "）=> 本条工具**不可**断言受该闸门控制")
        for g in c["egress_verified"]:
            a("- **出网（已核对）**：" + g["mode"] + " @ " + BT + g["site"] + BT
              + "（sentinel " + BT + g["sentinel"] + BT + "）—— " + g["why"]
              + ("；**打授权目标**" if g["touches_target"] else "；不碰授权目标"))
        for g in c["egress_unverified"]:
            a("- ⚠️ **出网未能核对**：" + g["mode"] + " @ " + BT + g["site"] + BT
              + "（sentinel " + BT + g["sentinel"] + BT + " 不在该文件）=> "
              + "本条**不计入**" + BT + "sends_real_traffic" + BT
              + "，但也不得据此断言它不发包")
        if e["settings_gates"]:
            bits = []
            for g in e["settings_gates"]:
                bits.append(BT + g["setting"] + BT + "（默认 " + str(g["default"])
                            + ("" if g["enabled_by_default"] else "，**默认关闭**") + "）")
            a("- **配置闸**：" + "、".join(bits))
        a("- **annotations**：" + json.dumps(e["annotations"], ensure_ascii=False,
                                            sort_keys=True))
        a("")
        a(BT * 3 + "json")
        a(json.dumps({"name": e["name"], "description": e["description"],
                      "inputSchema": e["inputSchema"]}, ensure_ascii=False, indent=2))
        a(BT * 3)
        a("")
    a("## danger_guard 权威台账（摘自 core/danger_guard.py）")
    a("")
    dc = manifest["danger_catalog"]
    a("- 模式：" + ", ".join(dc["modes"]) + "（默认 " + BT + dc["default_mode"] + BT + "）")
    a("- 放行方式：" + dc["how_to_allow"])
    a("")
    a("| op | 说明 |")
    a("|---|---|")
    for k, v in sorted(dc["ops"].items()):
        a("| " + BT + k + BT + " | " + v + " |")
    a("")
    a("## 外部 agent 的最小接入手册")
    a("")
    a("1. 只调 " + BT + "sends_real_traffic" + BT + " 之外的分类即可做纯只读规划"
      "（" + BT + "scan.status" + BT + " / " + BT + "scan.findings" + BT + " / "
      + BT + "engine.list" + BT + " / " + BT + "report.get" + BT + "）。")
    a("2. 要发包：先看 scope 执法一列。只有标 **ALLOWED_SCOPE 白名单** 的工具会在 MCP 层"
      "拒绝越界目标；标「仅 scheme 校验」的工具**不会**替你拦越界 —— 范围责任在使用方。")
    a("3. 要利用：" + BT + "danger_guard" + BT + " 默认 " + BT + "deny" + BT
      + "，被拦时返回结构化 " + BT + "denied" + BT + " 而不是异常；放行需显式配置，不要靠重试。")
    a("4. 默认关闭的工具（见「默认配置下不可用」）需要先改配置，否则会拿到结构化「未启用」说明。")
    a("")
    return "\n".join(lines)


def _safe_stdout(text: str) -> None:
    """Windows 控制台默认 cp936：中文直接 print 会 UnicodeEncodeError。"""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - 老解释器 / 重定向到不支持的对象
        pass
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode("utf-8", "replace").decode("utf-8", "replace"))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="导出 vulnclaw 的 MCP 工具清单（源码事实驱动）")
    ap.add_argument("--json-out", default="", help="另写一份纯 JSON 清单到该路径")
    ap.add_argument("--print", dest="to_stdout", action="store_true",
                    help="打到 stdout 而不落盘")
    args = ap.parse_args(argv)

    manifest = build_manifest()
    markdown = render_markdown(manifest)

    if args.to_stdout:
        _safe_stdout(markdown)
    else:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(markdown, encoding="utf-8", newline="\n")
        _safe_stdout("WROTE " + OUT.relative_to(ROOT).as_posix())

    if args.json_out:
        p = Path(args.json_out)
        if not p.is_absolute():
            p = ROOT / p
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                     encoding="utf-8", newline="\n")
        _safe_stdout("WROTE " + (p.relative_to(ROOT).as_posix()
                                 if p.is_relative_to(ROOT) else str(p)))

    s = manifest["summary"]
    _safe_stdout(
        "SUMMARY tools=%d local=%d intel=%d traffic=%d danger_gated=%d "
        "unproven_gates=%d egress_unverified=%d"
        % (s["tools_total"], s["by_category"][CATEGORY_LOCAL],
           s["by_category"][CATEGORY_INTEL], s["by_category"][CATEGORY_TRAFFIC],
           s["danger_guard_gated"], s["danger_guard_unproven_gates"],
           s["egress_unverified_sites"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
