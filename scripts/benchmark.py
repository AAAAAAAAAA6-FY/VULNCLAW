#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""G.1 引擎 benchmark：用 fixture（正反例 + mock 响应）测引擎，输出检出率/误报率基线。

设计要点：
  - **不依赖真实靶场**：每个 case 自带 responses，benchmark 把它注入引擎模块的
    async_get，从而可离线、可重复地评估引擎（含合并后的规则驱动引擎）。
  - ⚠️ **「离线」有一个前提（2026-10-01 实测）**：HTTP 层确实不出网，但 `base.py::_ai_probe`
    的 **AI 探针默认开启**（`settings.ai_probe_enabled` 默认 True，全仓库无一处置 False），
    而 XSS 引擎每次参数探测都会先调它（`web_xss_engines.py:167` 是全项目唯一调用点）
    ⇒ 实测真发大模型请求（open.bigmodel.cn / dashscope.aliyuncs.com 各一条真实 POST）。
    **需要完全离线请设 `AI_PROBE_ENABLED=0`** —— 该字段 2026-09-16 补登时的自述意图原文就是
    「避免 fixture 与 benchmark 触发真实 LLM 调用」，但**此前从未被接上**（典型的声明≠接线）。
    这正好补上"local_lab 只覆盖十余类漏洞、其余引擎无法评估"的缺口。
  - **正反例成对**：positive = 应检出（漏了就是 FN）；negative = 不应检出
    （报了就是 FP）。这样"零误报的零发现"骗不了人。
  - 判定口径：
      expect=positive 且有 finding → TP ；无 finding → FN
      expect=negative 且有 finding → FP ；无 finding → TN
      检出率 = TP / (TP+FN)   误报率 = FP / (FP+TN)

用法：
    python scripts/benchmark.py                # 跑全部 fixture 并打印
    python scripts/benchmark.py --save         # 额外写入基线文件
输出：
    控制台表格 + tests/fixtures/benchmark_baseline.json
"""
from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse
from typing import Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

# 2026-10-09 修缺陷 E：异常输出改用 logger（写 **stderr**）。
# `print` 写 stdout，会被 `fixture_health_check.py` 的 `--quiet`
# （`redirect_stdout(io.StringIO())`）静默吞掉 ⇒ 异常不可观察。
from vulnclaw.core.logger import logger  # noqa: E402 - 必须在 sys.path 前置之后

# 2026-10-01 接线：本脚本自述「可离线」，但 AI 探针（settings.ai_probe_enabled，默认 True）
# 会让 XSS 路径真发大模型请求（实测 open.bigmodel.cn / dashscope.aliyuncs.com 各一条真实 POST）。
# 该字段 2026-09-16 补登时的自述意图原文就是「避免 fixture 与 benchmark 触发真实 LLM 调用」，
# 但 `.env`/`.env.example`/scripts/CI 全仓库从未设置过它 ⇒ 属典型「声明≠接线」。
# 这里用 setdefault 接上：默认关闭（真离线、不耗配额、不把 fixture 数据外发）；
# 需要连同 AI 探针一起评估时显式 `set AI_PROBE_ENABLED=1` 覆盖即可（此时下方会打印提示）。
# 必须在任何 vulnclaw 导入之前执行 —— settings 在实例化时读取 env。
# 实测依据：开关开/关两次全量基准的 TP/FN/FP/TN、branch_miss、detection_rate **逐项相同**
# （探针「只前置不替代，固定列表完整保留」），故不影响既有基线可比性。
os.environ.setdefault("AI_PROBE_ENABLED", "0")

# 复刻 scan.py：在任何 vulnclaw 导入前先装 numpy 兼容桩（Python 3.13+/Windows 防段错误）
try:
    from vulnclaw.core.numpy_compat import install_numpy_compat_stub_if_needed

    install_numpy_compat_stub_if_needed()
except Exception:  # noqa: BLE001 - 桩不可用时继续，多数场景本就不需要
    pass

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "engines"
BASELINE = ROOT / "tests" / "fixtures" / "benchmark_baseline.json"
DEFAULT_SCENARIOS_DIR = ROOT / "scripts" / "benchmarks"


def _format_metric(value) -> str:
    """Format a ratio for stable CI output while preserving unavailable values."""
    return f"{value:.4f}" if isinstance(value, (int, float)) else "NA"


def _format_optional_metric(value) -> str:
    """Format optional counters/timings without turning missing data into zero."""
    return str(value) if isinstance(value, (int, float)) else "NA"


def _meets_quality_gate(value, minimum: float) -> bool:
    """Missing quality data cannot satisfy a non-zero requested gate."""
    return minimum <= 0.0 or (
        isinstance(value, (int, float)) and value >= minimum
    )


def _passes_fixture_gate(
    detection_rate: float,
    false_rate: float,
    min_detection_rate: float,
    max_false_rate: float,
) -> bool:
    return (
        detection_rate >= min_detection_rate
        and false_rate <= max_false_rate
    )


def _load_yaml(path: Path) -> Dict:
    import yaml  # 局部导入：脚本可独立运行

    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


_TMPL_RE = re.compile(
    r"\{\{\s*(echo|echo_match|echo_hex)\s*:\s*([A-Za-z0-9_\-\[\]\.\*]+)\s*(?::\s*([^}]+?)\s*)?\}\}"
)


def _collect_request_values(url, kwargs) -> Dict[str, List[str]]:
    """收集本次请求携带的所有参数值（URL 全文 + query + data/json 表单体）。

    `__url__` 保存 URL 全文（含 path）：走私类引擎的随机 marker 在**路径**里
    （如 `GET /smuggled-<hex>`），query/body 解析取不到，只能从 URL 全文提取。
    """
    values: Dict[str, List[str]] = {}
    try:
        values.setdefault("__url__", []).append(str(url))
    except Exception:  # noqa: BLE001
        pass
    try:
        for key, val in parse_qs(urlparse(str(url)).query).items():
            values.setdefault(key, []).extend(val)
    except Exception:  # noqa: BLE001 - 解析失败不影响其它来源
        pass
    for holder in ("data", "json", "params"):
        payload = kwargs.get(holder)
        if isinstance(payload, dict):
            for key, val in payload.items():
                values.setdefault(str(key), []).append(str(val))
        elif isinstance(payload, str):
            try:
                for key, val in parse_qs(payload).items():
                    values.setdefault(key, []).extend(val)
            except Exception:  # noqa: BLE001
                pass
    return values


def _merge_history(history: Dict[str, List[str]], values: Dict[str, List[str]]) -> None:
    """把本次请求的参数值并入历史池（供后续"不带 payload 的验证请求"回放 marker）。"""
    if history is None:
        return
    for key, vals in (values or {}).items():
        history.setdefault(key, []).extend(vals)


def _render_dynamic_body(body: str, url, kwargs, history=None) -> str:
    """渲染 body 中的动态占位符：`{{echo:param}}`、`{{echo_match:param:regex}}`。

    为什么需要：部分引擎的判据依赖**运行时随机值**——JSONP 引擎的
    `vlcjsp+token_hex(4)` callback、原型污染引擎的 `vlc_polluted_<hex>` marker、
    SSI 引擎的 `vlcssi+token_hex(4)` token。写死的 fixture 与随机值永不相等，
    这些正例就**静默变成假正例**（2026-09-16 健康检查一次拉出 29 个）。

    取值优先级：本次请求参数 → 历史请求池（`history`）。后者是为"落地验证"
    这类**不带 payload 的后续请求**准备的：如原型污染注入后 GET `/api` 验证，
    该请求本身不含 marker，但服务端已"记住"了污染，响应里会带 marker。

      - `{{echo:callback}}`              回显 `callback` 参数原值；
      - `{{echo_match:param:<regex>}}`   从 `param` 参数值里正则提取随机 marker；
      - `{{echo_match:*:<regex>}}`       从本次 + 历史**全部**参数值里搜。
    """
    if "{{" not in body:
        return body
    values = _collect_request_values(url, kwargs)
    history = history or {}

    def _sub(match: "re.Match[str]") -> str:
        kind, name, pattern = match.group(1), match.group(2), match.group(3)
        if name == "*":
            candidates = [v for vals in values.values() for v in vals]
            candidates += [v for vals in history.values() for v in vals]
        else:
            candidates = list(values.get(name) or [])
            if not candidates:
                candidates = list(history.get(name) or [])
        for candidate in candidates:
            if kind == "echo":
                return candidate
            if kind == "echo_hex":
                # 提取参数值里最长的 hex 串（12 位随机 token 这类；
                # 正则写法 `[0-9a-f]{12}` 里的 `{}` 会与模板语法冲突，故单独提供）
                found = re.findall(r"[0-9a-f]{8,}", candidate)
                if found:
                    return max(found, key=len)
                continue
            if pattern:
                found = re.search(pattern, candidate)
                if found:
                    return found.group(0)
        return ""

    return _TMPL_RE.sub(_sub, body)


def _when_matches(cond: str, values: Dict[str, List[str]], headers=None) -> bool:
    """匹配 `when` 条件。

    两种来源：
      - 请求参数值：`param=子串` / `param~正则`
      - 请求头（不分大小写）：`header:Name=子串` / `header:Name~正则`
        （弱口令引擎的 Basic 探测就是"同一 URL、按是否带 Authorization 返回不同响应"）
    """
    text = str(cond).strip()
    if text.lower().startswith("header:"):
        found = re.match(r"header:\s*([A-Za-z0-9_\-]+)\s*(=|~)\s*(.+)$", text, re.I)
        if not found:
            return False
        name, op, want = found.group(1).lower(), found.group(2), found.group(3).strip()
        source = {str(k).lower(): [str(v)] for k, v in (headers or {}).items()}
    else:
        found = re.match(r"([A-Za-z0-9_\-]+)\s*(=|~)\s*(.+)$", text)
        if not found:
            return False
        name, op, want = found.group(1), found.group(2), found.group(3).strip()
        source = values
    for candidate in source.get(name) or []:
        if op == "=" and want in candidate:
            return True
        if op == "~" and re.search(want, candidate):
            return True
    return False


def _select_response(entry, url, kwargs, history=None):
    """选定本次要用的响应配置。

    `entry` 为 dict 时即单响应（既有格式，向后兼容）；为 list 时按 `when`
    条件逐条匹配，取首个命中项，最后一条应留作无条件兜底。

    为什么需要：有些引擎的判定**依赖对不同请求给不同响应**——用户枚举引擎
    分别用 `admin` 与随机 ghost 用户名登录，比较两种响应差异。mock 若对同一
    URL 恒返回同一响应，差异恒为 0，正例就永远跑不出来（2026-09-16 健康检查
    发现 app 的 `auth_enumeration::login_user_enum_diff` 正是此因）。
    """
    if not isinstance(entry, list):
        return entry
    values = _collect_request_values(url, kwargs)
    headers = kwargs.get("headers") or {}
    for candidate in entry:
        if not isinstance(candidate, dict):
            continue
        cond = candidate.get("when")
        if not cond or _when_matches(cond, values, headers):
            return candidate
    return None


def _make_fake_async_get(responses: Dict, history: Dict = None):
    """按 URL 子串匹配返回预设响应（模拟 async_get 的 (status, text, headers)）。

    支持字段：
      - status/body/reflect：既有能力（reflect 把 query 参数值拼入 body）；
      - body 内的 `{{echo:...}}` / `{{echo_match:...:regex}}` 动态模板（见 _render_dynamic_body）；
      - headers：响应头 dict（CORS 等仅看响应头的引擎需要）；
      - ws_accept：按请求的 Sec-WebSocket-Key 动态计算 RFC6455 Accept 头
        （WebSocket 握手语义：Key 每次随机，故 Accept 无法预写，必须动态计算）；
      - delay：可选延迟（秒，float/int），命中响应后 `await asyncio.sleep(delay)`
        再返回 —— 供**按请求耗时判定**的分支在 mock 下也可 fixture 化
        （如 GraphQL 别名碰撞/递归查询/深度嵌套的「性能问题」型，判据 elapsed > 阈值）。
        不写该键即完全不 await ⇒ 与历史行为逐字节一致。

    `history` 为跨请求共享的参数值池（由 `_run_case` 注入，GET/POST 共用），
    使"注入请求带来的随机 marker"能在后续验证请求的响应里复现。
    """
    calls = []
    shared_history: Dict[str, List[str]] = history if history is not None else {}

    async def _get(url, *args, **kwargs):
        s = str(url)
        calls.append(s)
        _merge_history(shared_history, _collect_request_values(s, kwargs))
        for suffix, resp in (responses or {}).items():
            if str(suffix) in s:
                resp = _select_response(resp, s, kwargs, shared_history)
                if resp is None:
                    continue
                print(f"      [mock] HIT  {s} -> {resp.get('status', 200)}")
                body = _render_dynamic_body(str(resp.get("body", "")), s, kwargs, shared_history)
                if resp.get("reflect"):
                    values = parse_qs(urlparse(s).query)
                    reflected = " ".join(
                        unquote(value)
                        for entries in values.values()
                        for value in entries
                    )
                    body = body + reflected
                resp_headers: Dict = dict(resp.get("headers") or {})
                if resp.get("ws_accept"):
                    import base64 as _b64
                    import hashlib as _hl
                    req_headers = kwargs.get("headers") or {}
                    key = str(req_headers.get("Sec-WebSocket-Key") or "")
                    if key:
                        accept = _b64.b64encode(
                            _hl.sha1(
                                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("utf-8")
                            ).digest()
                        ).decode("utf-8")
                        resp_headers["Sec-WebSocket-Accept"] = accept
                if resp.get("delay"):  # 可选延迟（秒）→ 模拟慢响应，不写则不 await（零行为变化）
                    await asyncio.sleep(float(resp["delay"]))
                return int(resp.get("status", 200)), body, resp_headers
        print(f"      [mock] MISS {s} -> 404")
        return 404, "", {}

    _get.calls = calls
    return _get


def _make_fake_async_post(responses: Dict, history: Dict = None):
    """按 URL 子串匹配返回预设 POST 响应（同样支持动态模板与 headers）。

    与 `_make_fake_async_get` 一致支持可选的 `delay` 键（秒，float/int）：
    命中响应后 `await asyncio.sleep(delay)` 再返回，供按耗时判定的分支 fixture 化。
    不写该键即完全不 await ⇒ 与历史行为逐字节一致。
    """
    calls = []
    shared_history: Dict[str, List[str]] = history if history is not None else {}

    async def _post(url, *args, **kwargs):
        s = str(url)
        calls.append(s)
        _merge_history(shared_history, _collect_request_values(s, kwargs))
        for suffix, resp in (responses or {}).items():
            if str(suffix) in s:
                resp = _select_response(resp, s, kwargs, shared_history)
                if resp is None:
                    continue
                body = _render_dynamic_body(str(resp.get("body", "")), s, kwargs, shared_history)
                if resp.get("delay"):  # 可选延迟（秒）→ 模拟慢响应，不写则不 await（零行为变化）
                    await asyncio.sleep(float(resp["delay"]))
                return int(resp.get("status", 200)), body, dict(resp.get("headers") or {})
        return 404, "", {}

    _post.calls = calls
    return _post


def _run_probe_method(spec: Dict, engine, loop, method_name: str) -> List[Dict]:
    """调用引擎的**专有探针方法**（非 check/scan 的具名方法）。

    为什么需要：部分引擎把能力做成专有方法、不进通用调度池——如 OAuth 的
    `test_redirect_uri_hijack(url, params, session)`、Metamorphic 的
    `probe_replay_idempotency(endpoint, params, ...)`。fixture 若只能声明
    check/scan，这些用例就永远是假正例（明明是引擎真实能力，却测不到）。

    按方法签名尽力注入常见参数：url/endpoint 取 fixture 的 url|target；
    params 从 parsed_query 解析；jwt_token 取 fixture 的 jwt_token；
    session 传 None（引擎内部走已打桩的 HTTP 函数）。
    返回值归一化为 findings 列表。
    """
    probe = getattr(engine, method_name, None)
    if not callable(probe):
        print(f"  [!] case {spec.get('id')}: 引擎无方法 {method_name}")
        return []
    import inspect
    from urllib.parse import parse_qsl

    endpoint = spec.get("url", spec.get("target", "http://127.0.0.1:8080"))
    try:
        names = set(inspect.signature(probe).parameters)
    except (TypeError, ValueError):
        names = set()
    call_kwargs: Dict = {}
    if "url" in names:
        call_kwargs["url"] = endpoint
    if "endpoint" in names:
        call_kwargs["endpoint"] = endpoint
    if "params" in names:
        call_kwargs["params"] = dict(parse_qsl(str(spec.get("parsed_query") or "")))
    if "jwt_token" in names:
        # JWT 重放探针 detect_jwt_replay(url, jwt_token, session) 需要 fixture 提供令牌。
        # 旧实现不注入它 ⇒ 首次调用 TypeError、退化到 probe(endpoint) 仍缺 2 个位置参数
        # ⇒ case 直接返回 []，「JWT 重放攻击」这个分支永远测不到（假 FN）。
        call_kwargs["jwt_token"] = str(spec.get("jwt_token") or "")
    if "session" in names:
        call_kwargs["session"] = None
    try:
        result = loop.run_until_complete(
            asyncio.wait_for(probe(**call_kwargs), timeout=_case_wall_s(spec)))
    except TypeError:
        # 签名不兼容 → 退化为单位置参数（endpoint）
        result = loop.run_until_complete(
            asyncio.wait_for(probe(endpoint), timeout=_case_wall_s(spec)))
    if isinstance(result, list):
        return [r for r in result if isinstance(r, dict)]
    if isinstance(result, dict):
        return [result]
    if isinstance(result, tuple):
        return [r for r in result if isinstance(r, dict)]
    return []


def _case_wall_s(spec: Dict, default: float = 60.0) -> float:
    """单 case 的墙钟上限（秒）。fixture 可用顶层 `case_timeout_s` 覆盖。

    2026-10-26 P1（体检报告复核）：此前 _run_case 的三个执行点都没有超时保护 ⇒
    mock 未命中时引擎真发网（实测 dotnet_deser 4 次重试 × ~3s / case），
    把 fixture_health_check 拖到 pytest-timeout（120s）被杀。
    """
    try:
        v = float(spec.get("case_timeout_s") or 0)
        return v if v > 0 else default
    except (TypeError, ValueError):
        return default


def _run_case(spec: Dict, engine, loop) -> List[Dict]:
    """注入 mock 响应后运行 fixture 声明的 scan / check / 专有探针入口。"""
    module_name = spec.get("module") or getattr(
        engine.__class__, "__module__", ""
    )
    # GET/POST 共享同一个参数值池：注入请求（POST json 体）带来的随机 marker
    # 需在后续验证请求（GET /api）的响应里复现。
    shared_history: Dict[str, List[str]] = {}
    fake = _make_fake_async_get(spec.get("responses") or {}, shared_history)
    # POST 可用独立的 `post_responses`（缺省回退 responses）——有些引擎对同一 URL 的
    # GET（取表单/ViewState）与 POST（提交篡改值）要求**不同响应**，
    # 如 ViewState 引擎：GET 拿 __VIEWSTATE，POST 后应回显 MAC 校验失败。
    fake_post = _make_fake_async_post(
        spec.get("post_responses") or spec.get("responses") or {}, shared_history
    )
    had_benchmark_fake = hasattr(engine, "_benchmark_fake")
    previous_benchmark_fake = getattr(engine, "_benchmark_fake", None)
    setattr(engine, "_benchmark_fake", fake)
    orig = None
    orig_post = None
    mod = None
    had_async_get = False
    had_async_post = False
    # 其它 HTTP 动词同样按 responses 打桩：旧实现只打 async_get/async_post，
    # 于是用 async_options/async_put/async_delete 的引擎（verb_tampering、
    # cache_poison 等）会**真的发网**——fixture 结果既不可复现也不是离线。
    _extra_helpers = ("async_put", "async_delete", "async_options", "async_head")
    _extra_saved: Dict[str, object] = {}
    if module_name:
        mod = importlib.import_module(module_name)
        had_async_get = hasattr(mod, "async_get")
        orig = getattr(mod, "async_get", None)
        mod.async_get = fake
        had_async_post = hasattr(mod, "async_post")
        orig_post = getattr(mod, "async_post", None)
        if had_async_post:
            mod.async_post = fake_post
        for _name in _extra_helpers:
            if hasattr(mod, _name):
                _extra_saved[_name] = getattr(mod, _name)
                setattr(mod, _name, fake)
    try:
        method_name = str(spec.get("method") or "scan").lower()
        if method_name == "check":
            normal_resp = spec.get("normal_resp") or [200, "", {}]
            # 透传 fixture 声明的可选上下文（如 state_chain 二次触发需要的消费端点列表）
            extra_kwargs = {k: spec[k] for k in ("endpoints", "consumers") if spec.get(k)}
            # 2026-10-26 P1（体检报告复核）：每 case 墙钟闸。此前 fixture_health_check
            # 与本函数都没有超时保护 ⇒ mock 未命中时引擎真发网（dotnet_deser 实测
            # 4 次重试 × ~3s），把生成器拖到 pytest-timeout。闸超时 ⇒ 抛
            # asyncio.TimeoutError，由 fixture_health_check 记入 gated（未跑，不判好坏）。
            finding = loop.run_until_complete(
                asyncio.wait_for(
                    engine.check(
                        spec.get("url", spec.get("target", "http://127.0.0.1:8080")),
                        spec.get("param", "url"),
                        tuple(normal_resp),
                        spec.get("parsed_query", ""),
                        None,
                        **extra_kwargs,
                    ),
                    timeout=_case_wall_s(spec),
                )
            )
            return [finding] if finding else []
        if method_name == "scan":
            findings = loop.run_until_complete(
                asyncio.wait_for(
                    engine.scan(spec.get("target", "http://127.0.0.1:8080"), None),
                    timeout=_case_wall_s(spec),
                )
            )
            return findings or []
        # 专有探针方法（如 oauth.test_redirect_uri_hijack / metamorphic.probe_*）
        return _run_probe_method(spec, engine, loop, method_name)
    except Exception as exc:  # noqa: BLE001
        # ⚠️ 2026-10-09 修缺陷 E（Medium）：原实现是
        #      `print(...)` + `return []`  ⇒ **把异常静默转成「未检出」**。
        #   后果链（对 `expect=negative` 用例）：
        #     吞异常 → 返回 [] → `hit = False` → 健康检查的 `if hit:` 不成立
        #     → 不判假负例 ⇒ **算健康 ⇒ 假绿**。
        #   而 `fixture_health_check.py:86` 那段 `except` 因此**永不触发**
        #   ⇒ 变成「看起来有、实际死掉」的守卫。
        #
        #   改法两点：
        #   ① 用 **logger.error**（写 stderr）—— `print` 写 stdout，
        #      会被 `fixture_health_check` 的 `--quiet`（`redirect_stdout`）静默吞掉。
        #      ⚠️ 已 grep 消费方：`benchmark.py` 只被**子进程**调用
        #      （`fusion_acceptance.py:150`），**无人解析本句格式** ⇒ 改动安全。
        #   ② **重新抛出** —— 让调用方能区分「跑通了但没发现」与「崩了」。
        #      这是让 `fixture_health_check` 那段 except 复活的关键。
        logger.error(f"  [!] case {spec.get('id')} 执行异常: {exc}")
        raise
    finally:
        spec["_request_count"] = len(fake.calls)
        spec["_post_count"] = len(fake_post.calls)
        if mod is not None:
            if had_async_get:
                mod.async_get = orig
            else:
                delattr(mod, "async_get")
            if had_async_post:
                mod.async_post = orig_post
            for _name, _saved in _extra_saved.items():
                setattr(mod, _name, _saved)
        if had_benchmark_fake:
            engine._benchmark_fake = previous_benchmark_fake
        else:
            delattr(engine, "_benchmark_fake")


def _evidence_matches(case: Dict, findings: List[Dict]) -> bool:
    """正例是否命中 fixture 声明的 evidence_contains（= 分支归因，而非「有没有 finding」）。

    为什么需要：本模块既有判定是 `found = len(findings) > 0`，**任何一条 finding 都算
    TP** ⇒ 引擎即便命中的是**别的分支**也照样通过，「分支静默失效」不会被拦下
    （fixture 审计的初衷正是防这个）。本函数把声明的证据子串与实际产出的证据/识别文本
    比对，供 --strict-evidence 闸门与 FIXTURE_BRANCH_RATE 指标使用。

    声明为列表时要求**全部**命中；比对范围＝finding 的证据与识别文本拼接：
    evidence / evidence_chain / proof / response_evidence / title / type / description。

    比对**不区分大小写**（`Tomcat` vs `tomcat`、`As an AI` vs `as an ai` 只是措辞差异，
    不改变是哪个分支产出的），但**区分空白与标点**（那属于真的措辞不同，应当被暴露出来）。
    """
    expected = case.get("evidence_contains")
    if not expected:
        return False
    wants = [
        str(item).lower()
        for item in (expected if isinstance(expected, list) else [expected])
        if str(item)
    ]
    if not wants:
        return False
    keys = (
        "evidence", "evidence_chain", "proof", "response_evidence",
        "title", "type", "description",
    )
    blob = "\n".join(
        str(finding.get(key) or "")
        for finding in findings
        for key in keys
    ).lower()
    return all(want in blob for want in wants)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", action="store_true", help="写入基线文件")
    ap.add_argument(
        "--strict-evidence", action="store_true",
        help="正例须命中 evidence_contains 才计 TP（默认关＝沿用历史口径，保证可复现）",
    )
    ap.add_argument(
        # 2026-10-06新增（P2-2 评估用）：只报告分支归因，不改变判定。
        #
        # 为什么需要：`_evidence_matches` 的存在意义是拦「分支静默失效」
        # （引擎还活着，但命中的是别的分支 ⇒ 粗判定 `len(findings)>0` 照样算 TP）。
        # 但直接开 `--strict-evidence` 做门禁风险大：历史口径一直是
        # 「有 finding 即 TP」，一开会让大批 case 变 FN ⇒ 门禁立刻红。
        # ⇒ 先用本开关把「evidence 未命中」的 case 全部列出来并计数，
        #   评估真实规模后再决定是否升级为门禁。
        #
        # 与 `--strict-evidence` 的关系：互斥（都涉及归因，语义相反，
        # 同时给会让人误解哪个在生效）。
        "--report-evidence-miss", action="store_true",
        help=(
            "只报告分支归因缺口：打印 evidence_matched=False 的 case 明细与计数，"
            "但**不改变 TP/FP 判定**（默认口径不变）。用于评估"
            "--strict-evidence 若设为门禁的冲击面。与 --strict-evidence 互斥。"
        ),
    )
    ap.add_argument(
        # 只报告模式下把明细写到这里（默认打印到 stdout）
        "--evidence-miss-report", default="",
        help="配合 --report-evidence-miss：把明细写入该 markdown 路径",
    )
    ap.add_argument(
        "--mode", choices=("fixtures", "eval"), default="fixtures",
        help="fixtures 运行引擎 mock 基准；eval 评估已有扫描报告",
    )
    ap.add_argument(
        "--scenarios-dir", default=str(DEFAULT_SCENARIOS_DIR),
        help="eval 模式加载 YAML 剧本的文件或目录",
    )
    ap.add_argument("--report", help="eval 模式读取的 JSON/SARIF 扫描报告")
    ap.add_argument(
        "--min-recall", type=float, default=0.0,
        help="eval 模式最低召回率，低于此值返回非零状态",
    )
    ap.add_argument(
        "--min-precision", type=float, default=0.0,
        help="eval 模式最低精确率，低于此值返回非零状态",
    )
    ap.add_argument(
        "--min-evidence-rate", type=float, default=0.0,
        help="eval 模式最低证据率；报告缺少 finding 时不通过",
    )
    ap.add_argument(
        "--min-reproduction-rate", type=float, default=0.0,
        help="eval 模式最低复现率；报告缺少 finding 时不通过",
    )
    ap.add_argument(
        "--min-detection-rate", type=float, default=0.0,
        help="fixtures 模式最低总体检出率",
    )
    ap.add_argument(
        "--max-false-rate", type=float, default=1.0,
        help="fixtures 模式最高总体误报率",
    )
    args = ap.parse_args()

    # 2026-10-06（P2-2）：两个开关都改变/观察归因，语义相反，
    # 同时给会让人误解到底哪个在生效 ⇒ 直接拒绝而不是默默按其中一个跑。
    if args.strict_evidence and args.report_evidence_miss:
        print(
            "ARG_CONFLICT: --strict-evidence 与 --report-evidence-miss 互斥。\n"
            "  前者改判定（正例须命中证据才计 TP），后者只报告不改判定。\n"
            "  若要评估门禁冲击面，请只传 --report-evidence-miss。"
        )
        return 2

    if args.mode == "eval":
        if not args.report:
            print("EVAL_REPORT_REQUIRED")
            return 2
        report_path = Path(args.report)
        if not report_path.is_file():
            print(f"REPORT_NOT_FOUND {report_path}")
            return 2
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            scenarios = load_scenarios(args.scenarios_dir)
            result = evaluate_report(report, scenarios)
        except (OSError, ValueError, TypeError) as exc:
            print(f"EVAL_FAILED {exc}")
            return 2
        print(json.dumps(result, ensure_ascii=False, indent=2))
        print(
            f"EVAL_RECALL={result['recall']:.4f} "
            f"EVAL_PRECISION={result['precision']:.4f} "
            f"MIN_RECALL={args.min_recall:.4f} "
            f"MIN_PRECISION={args.min_precision:.4f} "
            f"MIN_EVIDENCE_RATE={args.min_evidence_rate:.4f} "
            f"MIN_REPRODUCTION_RATE={args.min_reproduction_rate:.4f}"
        )
        quality = result["quality"]
        print(
            f"EVAL_FINDINGS={quality['finding_count']} "
            f"EVAL_EVIDENCE_RATE={_format_metric(quality['evidence_rate'])} "
            f"EVAL_REPRODUCTION_RATE={_format_metric(quality['reproduction_rate'])} "
            f"EVAL_REQUESTS={_format_optional_metric(quality['request_count'])} "
            f"EVAL_ELAPSED_SECONDS={_format_optional_metric(quality['elapsed_seconds'])}"
        )
        evidence_ok = _meets_quality_gate(
            quality["evidence_rate"], args.min_evidence_rate
        )
        reproduction_ok = _meets_quality_gate(
            quality["reproduction_rate"], args.min_reproduction_rate
        )
        return 0 if (
            result["recall"] >= args.min_recall
            and result["precision"] >= args.min_precision
            and evidence_ok
            and reproduction_ok
        ) else 1

    if not FIXTURE_DIR.is_dir():
        print(f"NO_FIXTURE_DIR {FIXTURE_DIR}")
        return 2

    loop = asyncio.new_event_loop()
    try:
        rows: List[Dict] = []
        # 2026-10-06（P2-2）：分支归因缺口清单（--report-evidence-miss 用）
        evidence_misses: List[Dict] = []
        stats: Dict[str, Dict[str, int]] = {}

        for f in sorted(FIXTURE_DIR.glob("*.yaml")):
            data = _load_yaml(f)
            module_name = data.get("module") or ""
            class_name = data.get("class") or ""
            engine_name = data.get("engine") or class_name
            try:
                mod = importlib.import_module(module_name) if module_name else None
                cls = getattr(mod, class_name) if (mod and class_name) else None
                engine = cls() if cls else None
            except Exception as exc:  # noqa: BLE001
                print(f"[!] 引擎 {engine_name} 加载失败: {exc}")
                continue

            for case in data.get("cases") or []:
                if not isinstance(case, dict):
                    continue
                case = dict(case)
                # 修复：module/class 定义在 fixture 顶层，必须带进 case，
                # 否则 _run_case 拿不到模块名 → mock 不注入 → 引擎走真实 HTTP。
                case.setdefault("module", module_name)
                expect = str(case.get("expect") or "positive")
                started = time.perf_counter()
                findings = _run_case(case, engine, loop) if engine else []
                elapsed_seconds = time.perf_counter() - started
                found = len(findings) > 0
                # 分支归因：有 finding ≠ 命中了本 case 想证明的那个分支。
                evidence_matched = _evidence_matches(case, findings)
                if expect == "positive":
                    # 默认沿用历史口径（有 finding 即 TP）；--strict-evidence 才要求证据命中。
                    ok = found and (evidence_matched or not args.strict_evidence)
                    verdict = "TP" if ok else "FN"
                    # 2026-10-06（P2-2）：只报告模式下收集「检出但证据未命中」的 case。
                    # 这正是 --strict-evidence 会被判FN 的那一批 ⇒ 它的冲击面。
                    # 条件里的 not strict_evidence 保证本模式与门禁模式互斥不串味。
                    if (
                        args.report_evidence_miss
                        and not args.strict_evidence
                        and expect == "positive"
                        and found
                        and not evidence_matched
                    ):
                        evidence_misses.append(
                            {
                                "engine": engine_name,
                                "case": case.get("id"),
                                "file": f.name,
                                "evidence_expect": str(case.get("evidence_contains") or "")[:120],
                                "produced": " | ".join(
                                    str(
                                        finding.get(key) or ""
                                    )
                                    for finding in (findings[:2] or [{}])
                                    for key in ("type", "title", "evidence")
                                    if str(finding.get(key) or "").strip()
                                )[:160],
                            }
                        )
                else:
                    verdict = "FP" if found else "TN"
                top = (findings[0].get("title") or findings[0].get("type") or "") if findings else ""
                rows.append({
                    "file": f.name, "engine": engine_name, "case": case.get("id"),
                    "expect": expect, "found": found, "verdict": verdict,
                    "evidence_matched": evidence_matched,
                    "evidence_expect": str(case.get("evidence_contains") or "")[:60],
                    "severity": (findings[0].get("severity") if findings else ""),
                    "top": top[:48],
                    "evidence": any(
                        str(finding.get(key) or "").strip()
                        for finding in findings
                        for key in ("evidence", "evidence_chain", "proof", "response_evidence")
                    )
                    or any(finding.get("response_evidence") for finding in findings),
                    "reproduced": any(
                        finding.get(key) is True
                        for finding in findings
                        for key in ("exploit_verified", "exploit_reproduced", "revalidated",
                                    "exploited", "reproduced", "probe_confirmed", "oob_confirmed")
                    ) or any(
                        str(finding.get("blind_repro")) == "confirmed"
                        for finding in findings
                    ),
                    "request_count": int(case.get("_request_count", 0)) + int(
                        case.get("_post_count", 0)
                    ),
                    "elapsed_seconds": round(elapsed_seconds, 6),
                })
                st = stats.setdefault(engine_name, {"TP": 0, "FN": 0, "FP": 0, "TN": 0})
                st[verdict] += 1

        # ---- 输出 ----
        print("=" * 96)
        print(" 引擎 benchmark（fixture 驱动；HTTP 层离线可重复）")
        try:  # 2026-10-01：AI 探针默认开启会真调大模型 ⇒ 跑前显式提示，不再静默耗配额
            from vulnclaw.core.settings import settings as _settings

            if getattr(_settings, "ai_probe_enabled", True):
                print(" ⚠️ AI 探针已开启（AI_PROBE_ENABLED 默认 True）：XSS 路径会真实调用大模型"
                      "（消耗配额）。需要完全离线请设 AI_PROBE_ENABLED=0")
        except Exception:  # noqa: BLE001 - 提示失败不得影响基准本身
            pass
        print("=" * 96)
        print(f"{'引擎':<24}{'用例':<34}{'期望':<10}{'检出':<8}{'判定':<8}严重级/标题")
        print("-" * 96)
        for r in rows:
            print(
                f"{r['engine'][:23]:<24}{str(r['case'])[:33]:<34}{r['expect']:<10}"
                f"{('是' if r['found'] else '否'):<8}{r['verdict']:<8}{r['severity']} {r['top']}"
            )
        print("-" * 96)
        print(f"{'引擎':<24}{'TP':>6}{'FN':>6}{'FP':>6}{'TN':>6}{'检出率':>10}{'误报率':>10}")
        summary = []
        for name, st in stats.items():
            pos = st["TP"] + st["FN"]
            neg = st["FP"] + st["TN"]
            dr = (st["TP"] / pos * 100) if pos else 0.0
            fr = (st["FP"] / neg * 100) if neg else 0.0
            print(
                f"{name[:23]:<24}{st['TP']:>6}{st['FN']:>6}{st['FP']:>6}{st['TN']:>6}"
                f"{dr:>9.1f}%{fr:>9.1f}%"
            )
            summary.append({"engine": name, **st, "detect_rate": round(dr, 1),
                            "false_rate": round(fr, 1)})
        tot = {k: sum(s[k] for s in stats.values()) for k in ("TP", "FN", "FP", "TN")}
        pos = tot["TP"] + tot["FN"]
        neg = tot["FP"] + tot["TN"]
        print("-" * 96)
        print(
            f"{'合计':<24}{tot['TP']:>6}{tot['FN']:>6}{tot['FP']:>6}{tot['TN']:>6}"
            f"{(tot['TP'] / pos * 100) if pos else 0:>9.1f}%"
            f"{(tot['FP'] / neg * 100) if neg else 0:>9.1f}%"
        )
        detection_rate = (tot["TP"] / pos) if pos else 0.0
        false_rate = (tot["FP"] / neg) if neg else 0.0
        # 分支级口径：正例里有多少条**证据确实命中**（与「有没有 finding」解耦）。
        positives = [row for row in rows if row["expect"] == "positive"]
        branch_matched = sum(1 for row in positives if row["evidence_matched"])
        branch_miss_rows = [
            row for row in positives if row["found"] and not row["evidence_matched"]
        ]
        branch_miss = len(branch_miss_rows)
        branch_rate = (branch_matched / len(positives)) if positives else None
        quality = {
            "case_count": len(rows),
            "branch_matched_count": branch_matched,
            "branch_miss_count": branch_miss,
            "branch_rate": branch_rate,
            "evidence_count": sum(1 for row in rows if row["evidence"]),
            "evidence_rate": (
                sum(1 for row in rows if row["evidence"]) / len(rows)
                if rows else None
            ),
            "reproduced_count": sum(1 for row in rows if row["reproduced"]),
            "reproduction_rate": (
                sum(1 for row in rows if row["reproduced"]) / len(rows)
                if rows else None
            ),
            "request_count": sum(row["request_count"] for row in rows),
            "elapsed_seconds": round(
                sum(row["elapsed_seconds"] for row in rows), 6
            ),
        }
        print(
            f"FIXTURE_DETECTION_RATE={detection_rate:.4f} "
            f"FIXTURE_FALSE_RATE={false_rate:.4f} "
            f"MIN_DETECTION_RATE={args.min_detection_rate:.4f} "
            f"MAX_FALSE_RATE={args.max_false_rate:.4f}"
        )
        print(
            f"FIXTURE_EVIDENCE_RATE={_format_metric(quality['evidence_rate'])} "
            f"FIXTURE_REPRODUCTION_RATE={_format_metric(quality['reproduction_rate'])} "
            f"FIXTURE_REQUESTS={quality['request_count']} "
            f"FIXTURE_ELAPSED_SECONDS={quality['elapsed_seconds']:.6f}"
        )
        print(
            f"FIXTURE_BRANCH_RATE={_format_metric(branch_rate)} "
            f"FIXTURE_BRANCH_MATCHED={branch_matched} "
            f"FIXTURE_BRANCH_MISS={branch_miss} "
            f"STRICT_EVIDENCE={int(bool(args.strict_evidence))}"
        )
        if branch_miss_rows:
            print(
                f"[!] 分支归因未命中 {branch_miss} 条"
                "（有 finding，但声明的 evidence_contains 未出现在证据里 ⇒ 可能命中的是别的分支）:"
            )
            for row in branch_miss_rows[:40]:
                print(f"    - {row['engine']}/{row['case']}  期望证据: {row['evidence_expect']}")

        # ---- P2-2 评估报告（--report-evidence-miss）----
        # 只报告、不改判定：把「若开 --strict-evidence 会有多少 case变 FN」
        # 摊开成可决策的清单。退出码仍按既有门禁口径，**不被本模式影响**。
        if args.report_evidence_miss:
            total_pos = sum(1 for r in rows if r.get("expect") == "positive")
            rate = (len(evidence_misses) / total_pos) if total_pos else 0.0
            print("=" * 96)
            print(
                f"EVIDENCE_MISS_REPORT mode=report-only(判定未改) "
                f"POSITIVE_TOTAL={total_pos} MISS={len(evidence_misses)} "
                f"MISS_RATE={_format_metric(rate)}"
            )
            print(
                f"  ⇒ 若把 --strict-evidence 设为门禁，这 {len(evidence_misses)} 条"
                f"将由 TP 变 FN（约 {_format_metric(rate)} 的正例）。"
            )
            if args.evidence_miss_report:
                dest = Path(args.evidence_miss_report)
                dest.parent.mkdir(parents=True, exist_ok=True)
                md = [
                    "# 分支归因缺口清单（--report-evidence-miss，只报告不改判定）",
                    "",
                    f"- 正例总数：**{total_pos}**",
                    f"- `evidence_matched=False`：**{len(evidence_misses)}**",
                    f"- 占比：**{_format_metric(rate)}**",
                    "",
                    "> 「检出但证据未命中」= 引擎还活着，但命中的**可能不是本case 想证明的分支**。",
                    "> 这类回归靠 `len(findings)>0` 的粗判定**抓不到**，只有归因能抓。",
                    "> 本清单用于评估把 `--strict-evidence` 升级为 CI 门禁的冲击面——",
                    "> **它本身不改变任何判定**。",
                    "",
                    "| 引擎 | case | 期望证据 | 实际产出（前 160 字） |",
                    "|---|---|---|---|",
                ]
                for row in evidence_misses:
                    md.append(
                        f"| `{row['engine']}` | `{row['case']}` "
                        f"| `{row['evidence_expect'][:60]}` | `{row['produced'][:80]}` |"
                    )
                dest.write_text("\n".join(md) + "\n", encoding="utf-8")
                print(f"EVIDENCE_MISS_REPORT_FILE={dest}")
        print("=" * 96)

        if args.save:
            BASELINE.parent.mkdir(parents=True, exist_ok=True)
            BASELINE.write_text(
                json.dumps({
                    "summary": summary,
                    "total": tot,
                    "quality": quality,
                    "cases": rows,
                },
                           ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            print(f"BASELINE_SAVED={BASELINE}")
        return 0 if _passes_fixture_gate(
            detection_rate,
            false_rate,
            args.min_detection_rate,
            args.max_false_rate,
        ) else 1
    finally:
        loop.close()


import os as _os  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


# ---------------------------------------------------------------------------
# 兼容层（2026-09-09）：G.1 重写为 fixture 驱动基准后，保留旧评测 API，
# 供 tests/test_benchmark_eval.py（D7.2 剧本评测）继续收集运行 —— 纯增量，不参与新 main 逻辑。
# ---------------------------------------------------------------------------
_VULN_TYPE_ALIASES = {
    "xss": "xss", "cross-site scripting": "xss", "cross site scripting": "xss",
    "反射型xss": "xss", "存储型xss": "xss", "dom xss": "xss",
    "sqli": "sqli", "sql injection": "sqli", "sql注入": "sqli", "sql-injection": "sqli",
    "file upload": "file_upload", "file_upload": "file_upload", "文件上传": "file_upload",
    "lfi": "lfi", "local file inclusion": "lfi", "path traversal": "lfi",
    "rce": "rce", "remote code execution": "rce", "命令注入": "rce", "command injection": "rce",
    "cmdi": "cmdi",
    "ssti": "ssti", "template injection": "ssti", "模板注入": "ssti",
    "ssrf": "ssrf", "server-side request forgery": "ssrf",
    "xxe": "xxe", "xml external entity": "xxe",
    "idor": "idor", "insecure direct object reference": "idor",
    "jwt": "jwt", "jwt bypass": "jwt", "json web token": "jwt",
    "cors": "cors", "misconfigured cors": "cors",
    "sensitive files": "sensitive_files", "sensitive_file": "sensitive_files",
    "信息泄露": "info_leak", "information disclosure": "info_leak",
    "info disclosure": "info_leak", "info_leak": "info_leak",
    "directory listing": "directory_listing",
    "csrf": "csrf", "cross-site request forgery": "csrf",
    "open redirect": "open_redirect", "redirect": "open_redirect",
    "nosql": "nosql", "nosql injection": "nosql",
    "deserialization": "deser", "deser": "deser", "反序列化": "deser",
}


def normalize_vuln_type(raw) -> str:
    """剧本期望名 / 引擎报告 type → 规范漏洞类名（未识别原样小写返回，宁保守）。"""
    if raw is None:
        return ""
    s = str(raw).strip().lower()
    if not s:
        return ""
    key = _VULN_TYPE_ALIASES.get(s)
    if key:
        return key
    best = ""
    best_len = 0
    for alias, canon in _VULN_TYPE_ALIASES.items():
        if alias in s and len(alias) > best_len:
            best = canon
            best_len = len(alias)
    return best or s


def _report_findings(report: dict) -> list:
    """从扫描报告中提取 finding 列表（平台 JSON / finding JSON / SARIF 2.1 三形态）。"""
    if not isinstance(report, dict):
        return []
    findings = (report.get("vulnerabilities")
                or report.get("findings")
                or report.get("results")
                or [])
    if not findings:
        for k, v in report.items():
            if k.endswith('_findings') and isinstance(v, list):
                findings = findings or []
                findings.extend(v)
    if findings:
        return list(findings)
    out: list = []
    for run in report.get("runs") or []:
        for res in run.get("results") or []:
            props = res.get("properties") or {}
            f: dict = {
                "type": res.get("ruleId") or props.get("type") or "unknown",
                "url": props.get("url") or "",
                "parameter": props.get("parameter") or "",
                "payload": props.get("payload") or "",
                "evidence": props.get("evidence") or "",
            }
            if props.get("severity"):
                f["severity"] = props.get("severity")
            out.append(f)
    return out


def evaluate_report(report: dict, scenarios: list) -> dict:
    """计算所有剧本期望漏洞的召回率/精确率（旧评测脚本依赖的稳定 API）。"""
    findings = _report_findings(report)
    found_types = set()
    for f in findings:
        vt = f.get("type") or f.get("vuln_type") or f.get("name")
        if vt:
            canon = normalize_vuln_type(vt)
            if canon:
                found_types.add(canon)
    expected = set()
    for s in scenarios:
        for ev in getattr(s, "expected_vulns", []) or []:
            canon = normalize_vuln_type(ev)
            if canon:
                expected.add(canon)
    tp = expected & found_types
    fn = expected - found_types
    fp = found_types - expected
    recall = len(tp) / len(expected) if expected else 1.0
    precision = len(tp) / len(found_types) if found_types else 1.0
    evidence_count = sum(
        1 for finding in findings
        if any(
            str(finding.get(key) or "").strip()
            for key in ("evidence", "evidence_chain", "proof", "response_evidence")
        ) or finding.get("response_evidence")
    )
    reproduced_count = sum(
        1 for finding in findings
        if any(
            finding.get(key) is True
            for key in ("exploit_verified", "exploit_reproduced", "revalidated",
                        "exploited", "reproduced", "probe_confirmed", "oob_confirmed")
        ) or str(finding.get("blind_repro")) == "confirmed"
    )
    quality = {
        "finding_count": len(findings),
        "evidence_count": evidence_count,
        "evidence_rate": evidence_count / len(findings) if findings else None,
        "reproduced_count": reproduced_count,
        "reproduction_rate": reproduced_count / len(findings) if findings else None,
        "request_count": next(
            (
                report.get(key)
                for key in ("request_count", "total_requests", "total_engine_calls")
                if isinstance(report.get(key), (int, float))
            ),
            None,
        ),
        "elapsed_seconds": (
            report.get("elapsed_seconds")
            if isinstance(report.get("elapsed_seconds"), (int, float))
            else None
        ),
    }
    return {
        "expected": sorted(expected),
        "found": sorted(found_types),
        "recall": recall,
        "precision": precision,
        "missed": sorted(fn),
        "extra": sorted(fp),
        "quality": quality,
    }


class TargetScenario:
    """剧本场景：期望发现的漏洞清单（旧评测脚本兼容定义）。"""
    def __init__(self, name: str, target: str, expected_vulns=None, auth=None):
        self.name = name
        self.target = target
        self.expected_vulns = list(expected_vulns or [])
        self.auth = auth

    @classmethod
    def from_dict(cls, d: dict):
        return cls(
            name=d.get("name", d.get("target", "unnamed")),
            target=d["target"],
            expected_vulns=d.get("expected_vulns", []),
            auth=d.get("auth"),
        )

    def __repr__(self):
        return f"TargetScenario(name={self.name!r}, target={self.target!r})"


def load_scenarios(path: str) -> list:
    """从 YAML 文件/目录加载剧本场景（旧评测脚本依赖的稳定 API）。"""
    import yaml as _yaml  # 局部导入

    if not _os.path.exists(path):
        raise FileNotFoundError(path)
    if _os.path.isdir(path):
        out: list = []
        for fn in sorted(_os.listdir(path)):
            if fn.endswith((".yaml", ".yml")):
                out.extend(load_scenarios(_os.path.join(path, fn)))
        return out
    with open(path, "r", encoding="utf-8") as fh:
        data = _yaml.safe_load(fh) or []
    return [TargetScenario.from_dict(d) for d in data]


if __name__ == "__main__":
    sys.exit(main())
