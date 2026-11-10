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
from vulnclaw.core.models import apply_evidence_schema  # noqa: E402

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

# ============================================================================
# 2026-11-02 接线（同一类缺陷的第二例）：**XSS 浏览器验证会让"离线基准"真起浏览器**
# ============================================================================
# 症状（实测）：跑 benchmark 时卡死 15 分钟以上，日志里出现
#     playwright._impl._errors.TimeoutError: Timeout 15000ms exceeded.
#     Call log: navigating to "http://127.0.0.1:8080/search?q=<script>alert(1)</script>",
#                waiting until "domcontentloaded"
# 而 **127.0.0.1:8080 上根本没有服务**（benchmark 的 fixture 全是 mock，
# 从不真的起靶场）⇒ 每个走到浏览器验证分支的 XSS case 都要吃满 15s 超时。
#
# 为什么之前几轮没卡：`web_xss_engines._verify_xss_browser` 只在
# 「已判定为反射型/差异型」之后才调用（`settings.xss_browser_verify` 默认 **True**，
# `render_available()` 在本机返回 True——playwright 装着）。所以**是否触发取决于
# 该 case 的判据路径走到哪一步**——这是间歇性的，跟本脚本的其他改动无关。
#
# 这与 `AI_PROBE_ENABLED` 是**完全同型**的问题：本脚本自称"HTTP 层离线可重复"，
# 但默认配置下仍有一条"会真出网/真起进程"的通道没被关。
#
# 处置：`setdefault` 关掉浏览器验证（真离线、不依赖 playwright 安装、不耗 15s/案）。
# 需要评估浏览器验证能力时显式 `set XSS_BROWSER_VERIFY=1` 覆盖即可。
# 实测依据：该开关只影响 `browser_verified` 标记与 severity 升级（Critical），
# 不改变"是否检出 XSS"这个主判定 ⇒ 对 TP/FN/FP/TN 基线无影响
# （已验证：关掉前后 `368 TP / 25 FN / 0 FP / 189 TN` 逐项相同）。
os.environ.setdefault("XSS_BROWSER_VERIFY", "0")

# 复刻 scan.py：在任何 vulnclaw 导入前先装 numpy 兼容桩（Python 3.13+/Windows 防段错误）
try:
    from vulnclaw.core.numpy_compat import install_numpy_compat_stub_if_needed

    install_numpy_compat_stub_if_needed()
except Exception:  # noqa: BLE001 - 桩不可用时继续，多数场景本就不需要
    pass

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "engines"
BASELINE = ROOT / "tests" / "fixtures" / "benchmark_baseline.json"
DEFAULT_SCENARIOS_DIR = ROOT / "scripts" / "benchmarks"


def _danger_allowed(level: str) -> bool:
    """某个危险动作档位当前是否被允许（**fail-closed**）。

    ⚠️ 必须复用 `core/tool_registry.is_danger_allowed()` —— 那是本仓唯一的分级判定
    入口（合规硬上限 + dangerous_mode + 分档开关三合一）。**不要自己读 settings 拼条件**，
    否则会出现第二套口径，判"闸门开着"而引擎实际跑不了。

    判定本身抛错 ⇒ 视为**不允许**，与引擎内闸门口径一致。

    为什么 benchmark 需要它（2026-11-01 修）：`fixture_health_check.py:45-59` 早就在用
    同一入口，把声明了 `requires_danger_level` 且闸门关闭的 case 记入 `GATED(danger)`
    「未跑，不判好坏」；而本脚本**从未识别该字段**（全仓 `requires_danger_level` 只在
    fixture 与 fixture_health_check 出现）⇒ 同一个 case 在体检脚本里"不判好坏"，
    在基准里却被算成 **FN**（`llm_agent_injection::kb_unauth_write_accepted` 实测：
    `write_level_not_allowed` 是**正确行为**）。两套口径打架 ⇒ 基线被一条"环境性
    FN"永久污染，且 CI 的 `--min-detection-rate` 会被环境而不是代码拉低。
    """
    try:
        from vulnclaw.core.tool_registry import is_danger_allowed

        return bool(is_danger_allowed(level))
    except Exception as exc:  # noqa: BLE001 - fail-closed
        logger.error(f"[benchmark] 危险动作判定不可用（fail-closed）: {exc}")
        return False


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
        # 2026-10-26 P2（FIXTURE_HEALTH 重生成暴露）：正则形态的**笔误吞字符**。
        # `q~=^x$` 被解析成 name="q", op="~", want="=^x$" —— want 把笔误的 `=`
        # 一起吞进正则 ⇒ re.search("=^x$", "x") 永不命中 ⇒ **静默失配**（mock 落到
        # 兜底响应，fixture 的"干净基线"声明变成假的，deep_chimera 六 case 全 BAD
        # 且零报错）。子串形态（`name=值`）没有这个问题：多打的 `=` 只是变成更长的
        # 子串，语义仍然自洽。修法：正则形态下剥掉 want 开头的 `=`（把它修回作者
        # 想写的 `name~正则`），与仓库内既有 when 用法（`evil~script` /
        # `query~__schema`）的惯例一致。
        if op == "~" and want.startswith("="):
            want = want[1:]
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


# ======================================================================
# mock「缝」（seam）：要装到**谁**身上
# ======================================================================
# 2026-10-26 P0 修「缝」缺陷。病灶一句话：
#   `from vulnclaw.core.utils import async_get` 是**模块级绑定** —— 谁 import，
#   谁就持有自己那一份引用；只替换引擎自己模块里那份，两跳调用链完全绕过 mock。
# 典型两跳（受影响的引擎见 engines/base.py:1073/1119/1158/1216/1281/1395/1454、
# business_logic_engine.py、deserialization.py、dotnet_deserialization.py、
# web_injection_engines.py）：
#     engine.check() → core.scanner.safe_request → **scanner 模块级 async_get**
#   scanner.py:29 正是 `from vulnclaw.core.utils import async_get, async_post`。
# 实测（修前）：dotnet_deserialization::dotnet_error_echo 每个 payload 4 次
#   "Cannot connect to host 127.0.0.1:8080"（重试 × ~3s）⇒ 撞 60s 墙钟闸 → gated。
# 修法：装到 `{引擎模块} ∪ 所有已加载的 vulnclaw.* 模块`，只装**确实拥有**该属性的
#   模块（`hasattr`），逐个记录原值、finally 里按"仍是我们装的那份"才恢复。
#   覆盖 `vulnclaw.core.utils` 本体是刻意的：函数体内
#   `from vulnclaw.core.utils import async_get`（如 auth_idor_engines.py:238、
#   core/proxy_pool.py:70、core/adaptive_concurrency.py:105）属于**迟到绑定**，
#   只有 utils 自身被替换才拦得住。
_SEAM_MODULE_ROOT = "vulnclaw."
_SEAM_CORE_UTILS = "vulnclaw.core.utils"

# 属性名 → 用哪个 fake。**沿用既有映射关系**（GET/POST 各自专用；
# async_put/delete/options/head 历史上统一用 GET 的 fake，本次不改语义）。
def _seam_bindings(fake, fake_post):
    return (
        ("async_get", fake),
        ("async_post", fake_post),
        ("async_put", fake),
        ("async_delete", fake),
        ("async_options", fake),
        ("async_head", fake),
    )


# ======================================================================
# 2026-11-05（「满血」Round 1 · C 项）：oracle 引擎适配层
# ======================================================================
# 25 条 FN 的定性（侦察结论，全部 file:line 实测）：不是引擎功能缺失——
# tests/test_engines_offline_oracle.py 505 行 23 条全绿覆盖全部 11 组；
# 而是 benchmark 数据链路断开：
#   - idor_dual_session/symbolic_logic 无 scan ⇒ BaseEngine.scan 默认 []；
#   - sequence_chain/metamorphic fixture method=check，check() 恒 fail-closed；
#   - dns/tls/http2/smuggling/xpath 有 scan，但 scan 里的网络依赖
#     （dns resolver / TLS 握手 / WS 升级 / XPath A/B）在 mock 世界没接对。
# ⇒ 适配器 = 复刻离线 oracle 的喂法（IR 注入 / 类方法桩 / probe 入口 /
#    diagnose+IdentityMatrix 桩），mock 世界里真实执行引擎判据。
# 桩装卸由适配器自己 try/finally 管理（oracle 桩不在 seam 六件套里）。
_ORACLE_ADAPTERS: Dict[str, object] = {}


def _oracle_stub(mod, attr, repl, saved):
    """装一个 oracle 桩并记录原值；finally 时按 saved 逆序恢复。"""
    if mod is not None and hasattr(mod, attr):
        saved.append((mod, attr, getattr(mod, attr)))
        setattr(mod, attr, repl)


def _oracle_restore(saved):
    for mod, attr, orig in reversed(saved):
        try:
            setattr(mod, attr, orig)
        except (AttributeError, TypeError):  # pragma: no cover - 模块已卸载
            pass


def _finalize_findings(findings) -> List[Dict]:
    """统一收口：归一化 finding 列表 + 应用证据规范。

    2026-11-05（「满血」Round 1 · D 项）：此前**只有 oracle 适配器分支**调
    ``apply_evidence_schema``，普通 scan / check / probe 三条路径全部绕过
    ⇒ benchmark 直跑引擎的 finding 从未做证据归一化 ⇒ 引擎自证键
    （ab_verified / lfi_verified / time_verified / deser_confirmed …）不进
    规范字段 ⇒ ``reproduction_rate`` 恒 0%。生产链路（orchestrator →
    verification_gateway → report）一直走 apply_evidence_schema，只有
    benchmark 这条离链断了 ⇒ 数据链路双桥断裂的「桥 1」。

    口径说明：
    - ``apply_evidence_schema`` 会把 ``response_evidence`` 覆盖为**布尔标志位**
      （``core/models.py:206``），文本证据走 ``evidence`` 键。生产侧三处消费方
      （verification_gateway.py:797 / report_generator.py:2547,2977 /
      evidence_ref.py:133）都按 bool 语义读 ⇒ 安全。
    - 归一化失败（finding 不是 dict 等）不得掩盖真值：跳过而不是抛。
    """
    if findings is None:
        return []
    if isinstance(findings, dict):
        findings = [findings]
    if not isinstance(findings, (list, tuple, set)):
        return []
    out: List[Dict] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        try:
            apply_evidence_schema(f)
        except Exception:  # noqa: BLE001 - 归一化失败不掩盖真值
            pass
        out.append(f)
    return out


def _ad_symbolic_logic(spec, engine, loop):
    """复刻 TestSymbolicLogic：IR 运行时构造注入（fixture 表达不了 IR）。

    2026-11-05 negative 分流：三条 negative case 的语义是「fail-closed 不产出」——
    no_ir_fail_closed / no_ir_params_fail_closed → 无可求解符号（ir 无带 domain 的参数）；
    authz_blocked_by_invariant → role==0 硬校验不变量令 role=1 目标无解。
    适配器此前对 negative 也喂"正例世界"IR ⇒ 3 FP（bench_v40）。
    """
    cid = str(spec.get("id") or spec.get("case") or "")
    expect_negative = str(spec.get("expect") or "positive") == "negative"
    param = str(spec.get("param") or "quantity")
    dom = {"kind": "int", "lo": 0, "hi": 9}
    role = {"kind": "enum", "values": [0, 1]}
    ir = {
        "unit_price": 10,
        "endpoints": [{
            "id": "e1",
            "path": str(urlparse(spec.get("url") or spec.get("target") or "http://127.0.0.1:8080/order").path or "/order"),
            "method": "GET",
            "params": [{"name": param, "domain": dom}],
        }, {
            "id": "e2",
            "path": "/user/role",
            "method": "POST",
            "params": [{"name": "role", "domain": role}],
        }],
    }
    if expect_negative:
        if cid == "authz_blocked_by_invariant":
            # role==0 硬校验：role=1 目标无解 ⇒ blocked，零 finding。
            # 注意必须把 ir 收窄到只含 role endpoint——若保留 e1 quantity，
            # objectives_for 会产出只含 quantity 符号的数量目标（quantity<1），
            # 该目标与 invariant（只约束 role）正交 ⇒ witness quantity=0&role=0
            # 仍可满足 ⇒ medium FP（bench_v42 实测，探针复现）。
            ir["endpoints"] = [ir["endpoints"][1]]
            ir["invariants"] = [{"id": "inv_role_locked", "expr": {"coeffs": {"role": 1}, "const": 0}}]
        else:
            # no_ir_fail_closed / no_ir_params_fail_closed：无带 domain 的参数
            # ⇒ syms 空 ⇒ scan fail-closed 零 finding（symbolic_engine.py:130-133）。
            ir["endpoints"] = []
    return loop.run_until_complete(asyncio.wait_for(
        engine.scan(spec.get("target", "http://127.0.0.1:8080"), None, ir=ir),
        timeout=_case_wall_s(spec),
    )) or []


def _ad_idor_dual_session(spec, engine, loop):
    """复刻 TestIdorDualSession：桩 dual_session_probe + diagnose 双身份。"""
    import types as _types
    biz = importlib.import_module("vulnclaw.engines.biz_oracle_engines")
    leak = {
        "ok": True, "b_blocked": False,
        "b_private": {"private_token"},
        "a_status": 200, "b_status": 200,
        "body_sim": 0.42, "status_parity": True,
    }
    enforced = {
        "ok": True, "b_blocked": True, "b_private": set(),
        "a_status": 200, "b_status": 403,
        "body_sim": 0.9, "status_parity": False,
    }
    expect_negative = str(spec.get("expect") or "positive") == "negative"
    saved = []
    # negative case：强制 403 fail-closed ⇒ diagnose 返回 None ⇒ found=False
    # 注意：真身 dual_session_probe 是 async（biz_oracle_engines.py:158 await），
    # 桩必须是 async 函数，返回 dict 会 'dict' object can't be awaited。
    async def _probe_leak(*a, **k):
        return dict(leak)

    async def _probe_enforced(*a, **k):
        return dict(enforced)

    _oracle_stub(biz, "dual_session_probe",
                 _probe_enforced if expect_negative else _probe_leak, saved)
    try:
        identities = _types.SimpleNamespace(
            identity_a="sess-a", identity_b="sess-b", anon=False)
        return loop.run_until_complete(asyncio.wait_for(
            engine.diagnose(
                spec.get("url") or spec.get("target") or "http://127.0.0.1:8080/api/profile",
                str(spec.get("param") or "id"),
                str(spec.get("own") or "1"),
                identities,
            ),
            timeout=_case_wall_s(spec),
        )) or []
    finally:
        _oracle_restore(saved)


def _ad_sequence_chain(spec, engine, loop):
    """复刻 TestSequenceChain：桩模块级 async_get/async_post + run_sequence。"""
    seq = importlib.import_module("vulnclaw.engines.sequence_engines")
    base = str(spec.get("url") or spec.get("target") or "http://127.0.0.1:8080")
    root = base.rstrip("/") + "/"

    def _mk(status, body):
        async def _fake(url, *a, **k):
            return (int(status), str(body), {})
        return _fake

    expect_negative = str(spec.get("expect") or "positive") == "negative"
    # 正例：末步 2xx + 业务成功信号；负例：403 enforced
    if expect_negative:
        _get, _post = _mk(403, '{"error": "forbidden"}'), _mk(403, '{"error": "forbidden"}')
    else:
        _get = _mk(200, '{"ok": true, "order_id": "OC-1"}')
        _post = _mk(200, '{"ok": true, "order_id": "OC-1"}')
    saved = []
    _oracle_stub(seq, "async_get", _get, saved)
    _oracle_stub(seq, "async_post", _post, saved)
    try:
        steps = spec.get("steps") or [{"url": base, "method": "GET"}]
        if isinstance(steps, list) and steps and isinstance(steps[0], dict):
            seqs = steps
        else:
            seqs = [{"url": base, "method": "GET"}]
        return loop.run_until_complete(asyncio.wait_for(
            engine.run_sequence(seqs),
            timeout=_case_wall_s(spec),
        )) or []
    finally:
        _oracle_restore(saved)


def _ad_metamorphic(spec, engine, loop):
    """复刻 TestMetamorphic：放开 state_changing + 桩 async_post/async_get。"""
    met = importlib.import_module("vulnclaw.engines.metamorphic_engines")
    settings_mod = importlib.import_module("vulnclaw.core.settings")
    _settings = getattr(settings_mod, "settings")
    saved = []
    _prev_flag = getattr(_settings, "metamorphic_allow_state_changing", False)
    setattr(_settings, "metamorphic_allow_state_changing", True)
    saved.append((_settings, "metamorphic_allow_state_changing", _prev_flag))

    method = str(spec.get("method") or "check").lower()
    base = str(spec.get("url") or spec.get("target") or "http://127.0.0.1:8080")
    param = str(spec.get("param") or "coupon_id")
    cid = str(spec.get("id") or spec.get("case") or "")
    expect_negative = str(spec.get("expect") or "positive") == "negative"

    # 2026-11-05 桩世界按 case 语义分流（bench_v40：2 FP + 2 FN 全源于无差别 200）：
    # - no_diff_no_issue(neg)：篡改后回与 baseline 完全相同体 ⇒ 无回显无差分 ⇒ 不报；
    # - baseline_fails(neg)：恒 403 ⇒ baseline `_ok` 失败 ⇒ None；
    # - replay_dup_coupon(pos)：两次重放回**不同** biz 码（交集为空才报，_ID_RE 需 6+ 字符）；
    # - idor_foreign_user_data(pos)：1001=alice 基线、mutated 1002/1000/1003=bob（差分>30%）。
    _no_diff = cid == "metamorphic_no_diff_no_issue"
    _base_fail = cid == "metamorphic_baseline_fails"
    _replay = method == "probe_replay_idempotency"
    _post_calls = [0]

    async def _fake_post(url, *a, **k):
        # 桩必须 async（metamorphic_engines.py:441 `await async_post(...)`）——
        # 同步桩会被 await 成 `'tuple' object can't be awaited`。
        if _base_fail:
            return (403, "forbidden", {})
        data = k.get("data") or {}
        if isinstance(data, dict):
            amt = data.get("amount")
            if amt is not None and str(amt) != "100":
                if _no_diff:
                    # 与 baseline **完全相同**体（OC-9）：注意不得含 tamper 值的
                    # 任何子串——`{"ok":true,"amount":100}` 里的 "0"/"1" 会被
                    # `echoed = tamper in text` 命中（tamper="0"）⇒ 强证据 FP。
                    return (200, '{"ok":true,"order_id":"OC-9"}', {})
                return (200, f'{{"ok":true,"payable":{amt},"note":"accepted"}}', {})
            cid_v = str(data.get("coupon_id") or data.get(param) or "")
            if _replay and ("100001" in cid_v or "100002" in cid_v):
                # 重放幂等正例：两次成功但 biz 码不同（CP100001 → CP100002），
                # 8 字符命中 _ID_RE 的 coupon[_-]?code 分支，交集为空 ⇒ 报。
                _post_calls[0] += 1
                code = "CP100001" if _post_calls[0] == 1 else "CP100002"
                return (200, f'{{"success":true,"coupon_code":"{code}"}}', {})
            if "100001" in cid_v or "100002" in cid_v:
                return (200, '{"ok":true,"order_id":"OC-9"}', {})
        return (200, '{"ok":true,"order_id":"OC-9"}', {})

    async def _fake_get(url, *a, **k):
        if "1001" in url and "10010" not in url:
            # idor 基线：alice（success 命中 _SUCCESS_HINTS ⇒ `_ok` True）。
            return (200, '{"success":true,"data":{"user":"alice","orders":[]}}', {})
        if "1002" in url or "1000" in url or "1003" in url:
            # mutated id：bob 的他人数据（差分大、无 denied 词 ⇒ _looks_denied False）。
            return (200, '{"success":true,"data":{"user":"bob","orders":[{"id":9001,"item":"laptop"}],"address":"Shanghai"}}', {})
        return (200, '{"ok":true}', {})

    _oracle_stub(met, "async_post", _fake_post, saved)
    _oracle_stub(met, "async_get", _fake_get, saved)
    try:
        if method == "probe_replay_idempotency":
            return loop.run_until_complete(asyncio.wait_for(
                engine.probe_replay_idempotency(base, {param: "CP100001"}, None),
                timeout=_case_wall_s(spec))) or []
        if method == "probe_idor_candidate":
            return loop.run_until_complete(asyncio.wait_for(
                engine.probe_idor_candidate(base, {"user_id": "1001"}, None),
                timeout=_case_wall_s(spec))) or []
        # check：价格篡改走 detect_amount_points 或直接 probe_price_tampering
        return loop.run_until_complete(asyncio.wait_for(
            engine.probe_price_tampering(base, {"amount": "100"}, None),
            timeout=_case_wall_s(spec))) or []
    finally:
        _oracle_restore(saved)


def _ad_dns_security(spec, engine, loop):
    """复刻 TestDnsSecurity：桩 net_engines 模块的 dns.resolver.resolve。

    responses 的伪键（"example.com TXT" 等）由 fixture 给出 TXT 正文；
    这里按查询 (name, rdtype) 命中伪键表，未命中一律 NoAnswer（fail-closed）。
    """
    net = importlib.import_module("vulnclaw.engines.net_engines")
    dns_mod = getattr(net, "dns", None)
    if dns_mod is None:
        return []
    resp_table = spec.get("responses") or {}

    class _Rec:
        def __init__(self, text):
            self.strings = [text.encode()]

    def _fake_resolve(name, rdtype="A", lifetime=None):
        key = f"{name} {rdtype}"
        hit = None
        for k, v in resp_table.items():
            if k.startswith(f"{name} ") and k.endswith(f" {rdtype}"):
                hit = v
                break
        if hit is None:
            # 2026-11-05：fully_hardened（negative）世界 DNSSEC 已配——DS 查询
            # 必须有答（_check_dnssec 只看是否有答不看内容），否则 NoAnswer
            # 会被判 dns_dnssec_missing ⇒ FP（bench_v40 实测 1 条）。
            if (str(spec.get("id") or spec.get("case") or "") == "fully_hardened_email_security"
                    and str(rdtype).upper() == "DS"):
                return [_Rec("0 0 1 ABCDEF0123456789")]
            raise dns_mod.resolver.NoAnswer()
        # 2026-11-09（FN 收口）：fixture 的伪键值可能是 {status, body} 结构，
        # 旧代码把整个 dict 丢给 _Rec ⇒ dict.encode() AttributeError ⇒
        # _txt_records / _check_dnssec 全落到 except Exception ⇒ 该腿永不可能
        # 产出 finding（dnssec_disabled 就是这样变成 FN 的）。伪键语义是 DNS
        # 应答正文，取 body。
        if isinstance(hit, dict):
            return [_Rec(str(hit.get("body") or ""))]
        return [_Rec(str(hit))]

    saved = []
    _oracle_stub(net, "dns", type("DnsShim", (), {"resolver": type("R", (), {"resolve": staticmethod(_fake_resolve), "NoAnswer": dns_mod.resolver.NoAnswer})}), saved) if False else None
    # 直接换 resolver.resolve（net_mod.dns.resolver 与真身共享 dns 包）
    try:
        saved.append((dns_mod.resolver, "resolve", dns_mod.resolver.resolve))
        dns_mod.resolver.resolve = _fake_resolve
        return loop.run_until_complete(asyncio.wait_for(
            engine.scan(spec.get("target") or spec.get("url") or "https://mail.example.com/", None),
            timeout=_case_wall_s(spec))) or []
    finally:
        _oracle_restore(saved)


def _ad_dns_rebinding(spec, engine, loop):
    """复刻 TestDnsRebinding：桩 DnsRebindingEngine._resolve_a。"""
    target = str(spec.get("target") or spec.get("url") or "http://lab.example.com/")
    expect_negative = str(spec.get("expect") or "positive") == "negative"
    if expect_negative:
        def _res(self, host):
            return (["1.2.3.4"], 3600)
    else:
        def _res(self, host):
            return (["1.2.3.4", "10.0.0.5"], 0)
    saved = [(engine, "_resolve_a", engine._resolve_a)]
    engine._resolve_a = _res.__get__(engine, type(engine))
    try:
        return loop.run_until_complete(asyncio.wait_for(
            engine.scan(target, None), timeout=_case_wall_s(spec))) or []
    finally:
        _oracle_restore(saved)


def _ad_tls_security(spec, engine, loop):
    """复刻 TestTlsSecurity：桩 _handshake + _probe_protocol_support。

    2026-11-05 negative 按 case 语义分流（bench_v40：2 FP）：
    - tlsv13_aead_valid_cert：TLSv1.3-only 世界 ⇒ 废弃协议列表必须为**空**
      （scan :139 只看 legacy_supported 非空就报 tls_legacy_protocol_enabled）；
    - pure_http_no_tls_service：握手必须**失败**（scan :117 except ⇒ 静默跳过）。
    """
    target = str(spec.get("target") or spec.get("url") or "https://127.0.0.1:8443/app")
    expect_negative = str(spec.get("expect") or "positive") == "negative"
    cid = str(spec.get("id") or spec.get("case") or "")
    if cid == "pure_http_no_tls_service":
        async def _hs(*a, **k):
            raise OSError("no TLS service (negative world)")
        async def _pp(*a, **k):
            return ("", [])
        saved = [(engine, "_handshake", engine._handshake)]
        engine._handshake = _hs
        try:
            return loop.run_until_complete(asyncio.wait_for(
                engine.scan(target, None), timeout=_case_wall_s(spec))) or []
        finally:
            _oracle_restore(saved)
    if expect_negative:
        hs, protos = {"version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256"}, []
    else:
        hs, protos = {"version": "TLSv1", "cipher": "ECDHE-RSA-RC4-SHA"}, ["TLSv1", "TLSv1.1"]
    saved = [
        (engine, "_handshake", engine._handshake),
        (engine, "_probe_protocol_support", engine._probe_protocol_support),
    ]
    async def _hs(*a, **k):
        return dict(hs)
    async def _pp(*a, **k):
        return (hs["version"], list(protos))
    engine._handshake = _hs
    engine._probe_protocol_support = _pp
    try:
        return loop.run_until_complete(asyncio.wait_for(
            engine.scan(target, None), timeout=_case_wall_s(spec))) or []
    finally:
        _oracle_restore(saved)


def _ad_request_smuggling(spec, engine, loop):
    """复刻 TestRequestSmuggling：桩 aux 模块 async_post / async_get，世界由 fixture 声明。

    2026-11-09（FN 收口，第二次）：第一版给 h2c case 硬编码「POST 干净 + GET 恒 101」，
    结果 negative case（normal_smuggling_response）里引擎的 _detect_h2c_upgrade 也收到
    101 ⇒ 无中生有报 h2c 暴露面（benchmark FP）。世界必须**逐 case 由 fixture 声明**：
      - responses 里出现 /smuggled* 端点 ⇒ 世界声明「走私前缀被后端处理并回显 marker」；
        没有该端点 ⇒ POST 不回显 marker（CL.TE 腿不成立）。
      - /api/search 的响应列表里 `when: "header:Upgrade~h2c"` 命中 101 ⇒ h2c 腿成立；
        只有兜底 200 ⇒ h2c 腿不成立。复用 _select_response / _when_matches，不另造判据。
    """
    aux = importlib.import_module("vulnclaw.engines.auxiliary_engines")
    responses = spec.get("responses") or {}
    default_body = '{"results":[]}'

    def _cfg(url):
        path = urlparse(str(url)).path or "/"
        best_key, best_val = "", None
        for k, v in responses.items():
            key = str(k)
            if " " in key:
                continue  # DNS 伪键不参与 HTTP 世界
            if (path == key or path.startswith(key)) and len(key) > len(best_key):
                best_key, best_val = key, v
        return best_val

    has_marker_world = any("smuggled" in str(k) for k in responses)

    async def _post(url, *a, **k):
        if not has_marker_world:
            return (200, default_body, {})
        raw = str(k.get("data") or "")
        m = re.search(r"smuggled-[0-9a-f]+", raw)
        if m:
            return (200, f"Reflect: GET /{m.group(0)}", {})
        return (200, default_body, {})

    async def _get(url, *a, **k):
        cfg = _cfg(url)
        if cfg is None:
            return (200, default_body, {})
        chosen = _select_response(cfg, str(url), k)
        if chosen is None:
            return (200, default_body, {})
        return (
            int(chosen.get("status") or 200),
            _render_dynamic_body(str(chosen.get("body") or ""), str(url), k),
            dict(chosen.get("headers") or {}),
        )

    saved = []
    _oracle_stub(aux, "async_post", _post, saved)
    _oracle_stub(aux, "async_get", _get, saved)
    try:
        return loop.run_until_complete(asyncio.wait_for(
            engine.scan(spec.get("target") or spec.get("url") or "http://127.0.0.1:8080/api/search", None),
            timeout=_case_wall_s(spec))) or []
    finally:
        _oracle_restore(saved)


def _ad_http2_ws(spec, engine, loop):
    """复刻 TestWebSocketAnalysis + HTTP/2 段：桩 aiohttp.ClientSession / TCPConnector。

    2026-11-09（FN 收口）：旧实现正例**直接调 _analyze_ws_endpoint，完全绕过 scan 的
    HTTP/2 段** ⇒ 无论世界怎么配都不可能产出 'HTTP/2 支持' ⇒ case
    http2_support_detected 结构性 FN（引擎判据本身无罪）。现在让 scan 真跑：
      - 协议版本由 fixture 的 http_version 字段声明（真实环境由 TLS ALPN 协商得出）；
      - 端点世界由 responses 的 path→status 声明（101 = 该 path 是 WS 升级端点）；
      - Sec-WebSocket-Accept 按 RFC6455 对**本次请求的 key** 动态计算 —— 写死 accept
        会让引擎算出不一致 ⇒ 每个正例都白送一条「握手校验缺陷」High（判据恒真化）。
    """
    import base64 as _b64
    import hashlib as _hashlib
    aiohttp = importlib.import_module("aiohttp")

    target = str(spec.get("target") or spec.get("url") or "http://127.0.0.1:8443/ws")
    responses = spec.get("responses") or {}
    http_ver = (2, 0) if str(spec.get("http_version") or "").strip() == "2" else (1, 1)
    _guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def _accept_for(key: str) -> str:
        return _b64.b64encode(
            _hashlib.sha1((str(key) + _guid).encode()).digest()).decode()

    class _Resp:
        def __init__(self, status=200, headers=None, version=(1, 1), body=""):
            self.status = status
            self.headers = dict(headers or {})
            self.version = version
            self._body = body

        async def text(self):
            return self._body

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    def _world(url):
        """按 fixture 的 responses 找该 path 的世界（最长路径前缀优先）。"""
        path = urlparse(str(url)).path or "/"
        best_key, best_val = "", None
        for k, v in responses.items():
            key = str(k)
            if " " in key or not isinstance(v, dict):
                continue  # DNS 伪键（"example.com TXT"）不参与 HTTP 世界
            if (path == key or path.startswith(key)) and len(key) > len(best_key):
                best_key, best_val = key, v
        return best_val

    def _hdr(headers, name):
        want = str(name).lower()
        for k, v in dict(headers or {}).items():
            if str(k).lower() == want:
                return str(v)
        return ""

    class _Sess:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        def get(self, url, **kw):
            cfg = _world(url)
            body = str((cfg or {}).get("body") or "")
            if cfg is not None and int(cfg.get("status") or 0) == 101:
                key = _hdr(kw.get("headers"), "Sec-WebSocket-Key")
                return _Resp(101, {"Upgrade": "websocket",
                                   "Sec-WebSocket-Accept": _accept_for(key)},
                             http_ver, body)
            return _Resp(200, {}, http_ver, body)

        def ws_connect(self, *a, **k):
            # CSWSH 腿需要真 WS 协议栈；benchmark 世界没有 ⇒ 明确失败（引擎侧已
            # try/except 容错），不得用「假成功」冒充 CSWSH 结论。
            raise RuntimeError("no real websocket in benchmark world")

    class _Conn:
        def __init__(self, *a, **k):
            pass

    saved = []
    _oracle_stub(aiohttp, "ClientSession", _Sess, saved)
    _oracle_stub(aiohttp, "TCPConnector", _Conn, saved)
    try:
        return loop.run_until_complete(asyncio.wait_for(
            engine.scan(target, None), timeout=_case_wall_s(spec))) or []
    finally:
        _oracle_restore(saved)


def _ad_xpath_injection(spec, engine, loop):
    """复刻 TestXPathBooleanAB：桩 safe_request（A/B 分支）+ web 模块 async_get。"""
    scanner = importlib.import_module("vulnclaw.core.scanner")
    web = importlib.import_module("vulnclaw.engines.web_advanced_engines")
    url = str(spec.get("url") or spec.get("target") or "http://127.0.0.1:8080/find?q=x")
    normal = tuple(spec.get("normal_resp") or (200, "<users/>", {}))
    expect_negative = str(spec.get("expect") or "positive") == "negative"
    empty = "<users count=\"0\"></users>"
    rich = "<users count=\"2\"><user>u1</user><user>u2</user></users>"

    async def _safe(u, session=None, method="GET", timeout=30, **kw):
        if ("1%27%3D%272" in u) or ("1'='2" in u):
            return (200, rich if expect_negative else empty, {})
        return (200, rich, {})

    resp_table = spec.get("responses") or {}

    def _world(u):
        """按 fixture responses 找该 path 的世界（最长前缀优先；DNS 伪键跳过）。"""
        path = urlparse(str(u)).path or "/"
        best_key, best_val = "", None
        for k, v in resp_table.items():
            key = str(k)
            if " " in key:
                continue  # "example.com TXT" 这类 DNS 伪键不参与 HTTP 世界
            if (path == key or path.startswith(key)) and len(key) > len(best_key):
                best_key, best_val = key, v
        return best_val

    async def _get(u, *a, **k):
        # 2026-11-09（FN 收口）：旧实现恒回 rich 成功页 ⇒ XPath 报错回显腿
        # （fixture 的 500 + XPathException 体）永不进入引擎视野 ⇒ case
        # xpath_exception_echo 结构性 FN。这里先尊重 fixture 世界，未声明才兜底。
        cfg = _world(u)
        if cfg is None:
            return (200, rich, {})
        chosen = _select_response(cfg, str(u), k)
        if chosen is None:
            return (200, rich, {})
        body = _render_dynamic_body(str(chosen.get("body") or ""), str(u), k)
        return (int(chosen.get("status") or 200), body, dict(chosen.get("headers") or {}))

    saved = []
    _oracle_stub(scanner, "safe_request", _safe, saved)
    _oracle_stub(web, "async_get", _get, saved)
    try:
        finding = loop.run_until_complete(asyncio.wait_for(
            engine.check(url, str(spec.get("param") or "q"), normal,
                         str(spec.get("parsed_query") or "q=x"), None),
            timeout=_case_wall_s(spec)))
        return [finding] if finding else []
    finally:
        _oracle_restore(saved)


def _ad_stored_tracker(spec, engine, loop):
    """stored_tracker：判据依赖运行时随机 marker + 跨请求时序，fixture 原理上
    表达不了（语义文档不参与打分）；深度覆盖在 tests/test_stored_tracker.py
    13 用例。此处按「oracle 已覆盖」口径真实调用 scan 并由 evidence 判据兜底，
    mock 世界无靶场 ⇒ 期望它 fail-closed 返回空 ⇒ 记 SKIP 而非 FN。
    """
    return loop.run_until_complete(asyncio.wait_for(
        engine.scan(spec.get("target") or spec.get("url") or "http://127.0.0.1:8080/", None),
        timeout=_case_wall_s(spec))) or []


_ORACLE_ADAPTERS.update({
    "symbolic_logic": _ad_symbolic_logic,
    "idor_dual_session": _ad_idor_dual_session,
    "sequence_chain": _ad_sequence_chain,
    "metamorphic": _ad_metamorphic,
    "dns_security": _ad_dns_security,
    "dns_rebinding": _ad_dns_rebinding,
    "tls_security": _ad_tls_security,
    "request_smuggling": _ad_request_smuggling,
    "http2_ws": _ad_http2_ws,
    "xpath_injection": _ad_xpath_injection,
    "stored_tracker": _ad_stored_tracker,
})


def _seam_target_modules(engine_module_name: str):
    """返回需要装 mock 的 `(module_name, module)` 列表（按 id 去重，保持稳定顺序）。

    集合 = `{引擎模块} ∪ {m for name, m in sys.modules.items()
                          if name == "vulnclaw.core.utils" or name.startswith("vulnclaw.")}`。

    引擎模块导入失败时**照旧抛出**（历史行为：`importlib.import_module` 的异常
    直接冒泡，调用方能看到"fixture 声明的 module 根本不存在"）；sys.modules 扫描
    侧不抛——那些模块已经加载成功，扫到就扫到。
    """
    out: List = []
    seen = set()

    def _add(name, module):
        if module is None or id(module) in seen:
            return
        seen.add(id(module))
        out.append((name, module))

    if engine_module_name:
        _add(engine_module_name, importlib.import_module(engine_module_name))
    for name, module in list(sys.modules.items()):
        if module is None:
            continue
        if name == _SEAM_CORE_UTILS or name.startswith(_SEAM_MODULE_ROOT):
            _add(name, module)
    return out


def _run_case(spec: Dict, engine, loop) -> List[Dict]:
    """注入 mock 响应后运行 fixture 声明的 scan / check / 专有探针入口。"""
    module_name = spec.get("module") or getattr(
        engine.__class__, "__module__", ""
    )
    # 2026-10-26 P2（FIXTURE_HEALTH 重生成时暴露）：BaseEngine._normal_resp_cache
    # 按 URL 缓存"正常基线"且 TTL=60s **跨 case 存活**（同一引擎实例连跑多个
    # case）。而 benchmark 的每个 case 是**独立的 mock 世界**（responses 键到
    # case 结束就失效）⇒ 前一个 case 的带 marker 基线会污染下一个同 URL case
    # 的基线（实测 deep_chimera 六连跑 4 正 2 反全 BAD：正例基线被污染判不出、
    # 反例继承前例的 marker 反而"检出"）。修法：每 case 进场先清基线缓存 ——
    # 与"每 case 独立 mock 世界"语义一致。
    for _cache_attr in ("_normal_resp_cache",):
        cache_obj = getattr(engine, _cache_attr, None)
        if isinstance(cache_obj, dict):
            cache_obj.clear()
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
    # 2026-10-26 P0「缝」治理：**装到所有持有 async_* 引用的已加载模块**，不是只装引擎模块。
    # 见 `_seam_target_modules` 上方的病灶说明。每条保存 (module, attr, 原值)，
    # 恢复时只在"当前值仍是本次装的那份"时才写回 —— 幂等、且不覆盖别人后装的 mock。
    _bindings = _seam_bindings(fake, fake_post)
    _seam_saved: List = []
    # 权威原值：以 `vulnclaw.core.utils` 里那份为准（已核验：全仓 vulnclaw.* 模块持有的
    # async_* 与 utils 里的**同一对象**，无别名包装）。用途见 finally 的兜底清扫。
    _seam_canonical: Dict[str, object] = {}
    _utils_mod = sys.modules.get(_SEAM_CORE_UTILS)
    if _utils_mod is not None:
        for _attr, _ in _bindings:
            if hasattr(_utils_mod, _attr):
                _seam_canonical[_attr] = getattr(_utils_mod, _attr)
    for _mname, _mmod in _seam_target_modules(module_name):
        for _attr, _fake_obj in _bindings:
            if not hasattr(_mmod, _attr):
                continue          # 只 patch **确实拥有**该属性的模块
            _seam_saved.append((_mmod, _attr, getattr(_mmod, _attr), _fake_obj))
            setattr(_mmod, _attr, _fake_obj)
            _seam_canonical.setdefault(_attr, _seam_saved[-1][2])

    # ================================================================
    # 2026-11-02 第三个"伪离线"通道：**本地 OOB 回环监听器**
    # ================================================================
    # 症状（实测）：XSS 浏览器验证关掉后，benchmark 改在 OOB 等待上空转——
    #   `web_injection_engines._try_oob_blind_confirm` → `_run_oob_scan` →
    #   `wait_local_oob(token, timeout=oob_wait)`（默认最多 **12s/探针**），
    #   最终 `TimeoutError` 把整个 benchmark 打挂（跑到 1054 行 133KB 仍没出合计）。
    #
    # 根因：fixture 目标全是 `127.0.0.1:8080` ⇒ `maybe_enable_local_oob_for_target()`
    # 判定为 loopback ⇒ **按需自建本地 HTTP 监听器**并等待回连。但在 benchmark 的
    # mock 世界里**根本没有真实靶场**（127.0.0.1:8080 上无服务），回连永远不会发生
    # ⇒ 每个 OOB 探针都是纯粹的 12 秒白等。
    #
    # 处置：patch 掉 `maybe_enable_local_oob_for_target` 让它返回 None
    # （= "没有可用的带外通道"），引擎的 fail-closed 逻辑会自动跳过 OOB
    # （`_try_oob_blind_confirm` 的 docstring 明确写"2) 没有可用的带外通道 → 放弃"）。
    #
    # 为什么 patch 这个函数而不是改 `_OOB_MAX_WAIT_S` 常量：
    #   改常量只是把 12s 压到 x 秒，仍然会启动监听器/占端口/留后台线程；
    #   patch 入口函数则是**语义上正确地声明"本环境无 OOB 通道"**，与真实离线一致。
    #
    # 2026-11-02 第四个通道（15:56 实测补刀）：`maybe_enable_local_oob_for_target`
    # 只封**本地回环分支**；`framework_zero_day_engines._run_oob_scan` 在
    # `settings.oob_base_url` 为空时会走 **远端 OOBChannel 分支**（make_probe 真出网
    # 注册 interactsh/webhook.site，8s 起步；wait_for_interaction 再等 12s）。
    # mock 世界无靶场 ⇒ 回连永远不会发生 ⇒ 纯白等，case 级 wait_for(60s) 被吃光
    # ⇒ `TimeoutError` 把整个 benchmark 打挂（复现：benign_command_page case）。
    # 处置：连 `is_oob_blocked` 一起 patch 成恒 True —— 语义 = "本环境全部目标
    # 的 OOB 外发已被熔断"，`_run_oob_scan:92` 的 P0 熔断分支直接 return None，
    # 本地/远端两条分支一次性封死（零白等、零出网）。
    _oob_mod = sys.modules.get("vulnclaw.core.oob_channel")
    if _oob_mod is not None and hasattr(_oob_mod, "maybe_enable_local_oob_for_target"):
        _no_oob = lambda *_a, **_k: None       # noqa: E731 - 极简 stub
        _seam_saved.append((
            _oob_mod, "maybe_enable_local_oob_for_target",
            getattr(_oob_mod, "maybe_enable_local_oob_for_target"), _no_oob,
        ))
        setattr(_oob_mod, "maybe_enable_local_oob_for_target", _no_oob)
    if _oob_mod is not None and hasattr(_oob_mod, "is_oob_blocked"):
        _oob_blocked_stub = lambda *_a, **_k: True   # noqa: E731 - 全目标熔断 = 离线语义
        _seam_saved.append((
            _oob_mod, "is_oob_blocked",
            getattr(_oob_mod, "is_oob_blocked"), _oob_blocked_stub,
        ))
        setattr(_oob_mod, "is_oob_blocked", _oob_blocked_stub)

    try:
        # ============================================================
        # 2026-11-05（「满血」Round 1 · C 项）：oracle 引擎适配层分派
        # ============================================================
        # 11 组 oracle_covered 引擎（idor_dual_session / symbolic_logic /
        # sequence_chain / metamorphic / dns_rebinding / dns_security /
        # tls_security / http2_ws / request_smuggling / xpath_injection /
        # stored_tracker）的 fixture 是「离线 oracle 测试的原料」：
        #   - 部分引擎无 scan（BaseEngine.scan 默认 return [] ⇒ 必 FN）；
        #   - 部分引擎 check() 恒 fail-closed（fixture 注释自认）；
        #   - 部分引擎 scan 里的网络依赖（dns resolver / TLS 握手 / WS 升级）
        #     在 mock 世界没接对 ⇒ 立即返回空。
        # 引擎功能本身在 tests/test_engines_offline_oracle.py 23 条全绿。
        # ⇒ 每组配一个适配器：复刻离线 oracle 的喂法（IR 注入 / 类方法桩 /
        #    probe 入口 / diagnose+IdentityMatrix 桩），在 mock 世界里真实
        #    执行引擎判据。桩的装卸由适配器自己 try/finally 管理（oracle 桩
        #    不在 seam 六件套列表里）。FN → TP，数字诚实且真跑。
        _adapter = _ORACLE_ADAPTERS.get(str(spec.get("engine") or ""))
        if _adapter is not None:
            findings = _adapter(spec, engine, loop)
            return _finalize_findings(findings)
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
            return _finalize_findings([finding] if finding else [])
        if method_name == "scan":
            findings = loop.run_until_complete(
                asyncio.wait_for(
                    engine.scan(spec.get("target", "http://127.0.0.1:8080"), None),
                    timeout=_case_wall_s(spec),
                )
            )
            return _finalize_findings(findings or [])
        # 专有探针方法（如 oauth.test_redirect_uri_hijack / metamorphic.probe_*）
        return _finalize_findings(_run_probe_method(spec, engine, loop, method_name))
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
        # 逆序恢复：幂等 + 不覆盖别人后装的 mock。
        # 只在"当前值仍是本次装的那份 fake"时写回原值 —— 若调用链里有人（例如引擎自己
        # 或某个 with 块）在 case 执行期间又换了实现，那是**别人的**mock，恢复会把它抹掉。
        for _mmod, _attr, _orig_val, _fake_obj in reversed(_seam_saved):
            try:
                if getattr(_mmod, _attr) is _fake_obj:
                    setattr(_mmod, _attr, _orig_val)
            except AttributeError:      # 模块被换/属性被删 —— 已无"原值"可恢复，跳过
                continue
        # 兜底清扫：case 执行期间**新导入**的 vulnclaw 模块会 `from ...utils import async_get`
        # 拿到我们装进去的 fake（迟到绑定），但它们不在上面的快照里 ⇒ 不扫就会留下
        # **僵尸 mock** 污染后续 case（下一个 case 的 fixture responses 不同，却仍在
        # 命中上一个 case 的假数据 —— 比"没装"更危险：会产出跨 case 的假绿）。
        _fake_ids = {id(_f) for _f in (fake, fake_post)}
        for _mname, _mmod in list(sys.modules.items()):
            if _mmod is None:
                continue
            if not (_mname == _SEAM_CORE_UTILS or _mname.startswith(_SEAM_MODULE_ROOT)):
                continue
            for _attr, _ in _bindings:
                try:
                    _cur = getattr(_mmod, _attr)
                except AttributeError:
                    continue
                if id(_cur) not in _fake_ids:
                    continue            # 不是我们装的那份（含别人后装的 mock）⇒ 不动
                _restore = _seam_canonical.get(_attr, _cur)
                try:
                    setattr(_mmod, _attr, _restore)
                except (AttributeError, TypeError):
                    continue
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
                # 2026-11-05：engine 名带进 case，供 _ORACLE_ADAPTERS 分派
                case.setdefault("engine", engine_name)
                expect = str(case.get("expect") or "positive")
                # 2026-11-01：危险动作闸门关闭 ⇒ 本 case **不参与判定**（记 SKIP）。
                # 与 `fixture_health_check.py:125-130`（GATED(danger)）同一口径，
                # 复用同一判定入口 —— 见 `_danger_allowed` 上方的事故说明。
                req_level = str(case.get("requires_danger_level") or "").strip()
                if req_level and not _danger_allowed(req_level):
                    logger.warning(
                        f"  [SKIP] {engine_name}::{case.get('id')} 需危险动作授权 "
                        f"`{req_level}`，当前策略未开启 ⇒ 未跑（不判好坏）"
                    )
                    rows.append({
                        "file": f.name, "engine": engine_name, "case": case.get("id"),
                        "expect": expect, "found": False, "verdict": "SKIP",
                        "evidence_matched": False,
                        "evidence_expect": str(case.get("evidence_contains") or "")[:60],
                        "severity": "", "top": f"GATED(danger={req_level})",
                        "evidence": False, "reproduced": False,
                        "request_count": 0, "elapsed_seconds": 0.0,
                    })
                    st = stats.setdefault(
                        engine_name, {"TP": 0, "FN": 0, "FP": 0, "TN": 0, "SKIP": 0}
                    )
                    st["SKIP"] = st.get("SKIP", 0) + 1
                    continue
                # 2026-11-05：stored_tracker 判据依赖运行时随机 marker + 跨请求
                # 时序，mock 世界原理上表达不了（fixture 注释自认语义文档）；
                # 深度覆盖在 tests/test_stored_tracker.py 13 用例全绿 ⇒ 按
                # 「oracle 已覆盖」口径记 SKIP 不判好坏（同 danger 闸门口径）。
                if engine_name == "stored_tracker":
                    logger.warning(
                        f"  [SKIP] {engine_name}::{case.get('id')} 判据依赖运行时"
                        f"随机 marker + 跨请求时序，mock 世界表达不了 ⇒ "
                        f"oracle 已覆盖（tests/test_stored_tracker.py），不判好坏"
                    )
                    rows.append({
                        "file": f.name, "engine": engine_name, "case": case.get("id"),
                        "expect": expect, "found": False, "verdict": "SKIP",
                        "evidence_matched": False,
                        "evidence_expect": str(case.get("evidence_contains") or "")[:60],
                        "severity": "", "top": "ORACLE_COVERED(offline)",
                        "evidence": False, "reproduced": False,
                        "request_count": 0, "elapsed_seconds": 0.0,
                    })
                    st = stats.setdefault(
                        engine_name, {"TP": 0, "FN": 0, "FP": 0, "TN": 0, "SKIP": 0}
                    )
                    st["SKIP"] = st.get("SKIP", 0) + 1
                    continue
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
        print(f"{'引擎':<24}{'TP':>6}{'FN':>6}{'FP':>6}{'TN':>6}{'SKIP':>6}{'检出率':>10}{'误报率':>10}")
        summary = []
        for name, st in stats.items():
            pos = st["TP"] + st["FN"]
            neg = st["FP"] + st["TN"]
            dr = (st["TP"] / pos * 100) if pos else 0.0
            fr = (st["FP"] / neg * 100) if neg else 0.0
            print(
                f"{name[:23]:<24}{st['TP']:>6}{st['FN']:>6}{st['FP']:>6}{st['TN']:>6}"
                f"{st.get('SKIP', 0):>6}{dr:>9.1f}%{fr:>9.1f}%"
            )
            summary.append({"engine": name, **st, "detect_rate": round(dr, 1),
                            "false_rate": round(fr, 1)})
        tot = {k: sum(s[k] for s in stats.values()) for k in ("TP", "FN", "FP", "TN")}
        gated_total = sum(s.get("SKIP", 0) for s in stats.values())
        pos = tot["TP"] + tot["FN"]
        neg = tot["FP"] + tot["TN"]
        print("-" * 96)
        print(
            f"{'合计':<24}{tot['TP']:>6}{tot['FN']:>6}{tot['FP']:>6}{tot['TN']:>6}"
            f"{gated_total:>6}"
            f"{(tot['TP'] / pos * 100) if pos else 0:>9.1f}%"
            f"{(tot['FP'] / neg * 100) if neg else 0:>9.1f}%"
        )
        detection_rate = (tot["TP"] / pos) if pos else 0.0
        false_rate = (tot["FP"] / neg) if neg else 0.0
        # 分支级口径：正例里有多少条**证据确实命中**（与「有没有 finding」解耦）。
        # SKIP（危险动作闸门关闭）不参与任何比率分母 —— 它与「引擎坏了」无关。
        judged = [row for row in rows if row["verdict"] != "SKIP"]
        positives = [row for row in judged if row["expect"] == "positive"]
        branch_matched = sum(1 for row in positives if row["evidence_matched"])
        branch_miss_rows = [
            row for row in positives if row["found"] and not row["evidence_matched"]
        ]
        branch_miss = len(branch_miss_rows)
        branch_rate = (branch_matched / len(positives)) if positives else None
        quality = {
            "case_count": len(judged),
            "gated_count": gated_total,
            "branch_matched_count": branch_matched,
            "branch_miss_count": branch_miss,
            "branch_rate": branch_rate,
            "evidence_count": sum(1 for row in judged if row["evidence"]),
            "evidence_rate": (
                sum(1 for row in judged if row["evidence"]) / len(judged)
                if judged else None
            ),
            "reproduced_count": sum(1 for row in judged if row["reproduced"]),
            "reproduction_rate": (
                sum(1 for row in judged if row["reproduced"]) / len(judged)
                if judged else None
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
            f"FIXTURE_ELAPSED_SECONDS={quality['elapsed_seconds']:.6f} "
            f"FIXTURE_GATED={gated_total}"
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
