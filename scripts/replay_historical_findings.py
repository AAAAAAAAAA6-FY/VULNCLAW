#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""历史扫描样本 × 当前判据 离线回放（replay）。

用途
----
读一份历史扫描报告（默认 ``_runtime_cache/baseline/http___testaspnet_vulnweb_com.json``，
2026-11-08 对授权靶场 testaspnet.vulnweb.com 的真实产物，70 条 finding），对每条
finding **重新取响应**（基线腿 + 攻击腿）并用**当前工作树的判据代码**再裁决一次，
产出四值结论（STILL_REPORTS / NOT_REPORTED / UNMAPPED / ERROR）。

设计约束（与任务书对齐）
------------------------
* 只用当前代码里的判据函数/辅助函数，不跑整站 ``scan()``；侵入最小的写法优先：
  - 纯判据型（spring4shell / prototype_pollution / ssrf / deserialization /
    dotnet_deserialization / file_upload / 安全头 / 信息泄露）：直接调用引擎模块里的
    判定辅助函数，用我们自己取到的两条腿响应复算；
  - 判据内建"自己发请求"的探针型（xss / log4shell / hpp / css_exfiltration）：调用
    对应的探针方法/``check()``，基线响应由本脚本提供。
* 结论必须来自本次实测响应，禁止直接读历史 ``evidence`` 字段下结论。
* 幂等：每次运行生成新的时间戳产物，不读上一次的输出。
* 逐条编号输出进度；单条失败只记 ERROR，不中断整体。
* 请求预算硬上限（默认 300）+ 并发上限（默认 4）。

产物（全部落在 ``_runtime_cache/replay/``）
-------------------------------------------
* ``replay_<ts>.jsonl``  —— 每条 finding 一行
* ``replay_<ts>.md``      —— 按 type 汇总表 + 按引擎分组 + UNMAPPED 清单
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# sys.path / 运行环境（必须在 import vulnclaw 之前完成）
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

DEFAULT_REPORT = ROOT / "_runtime_cache" / "baseline" / "http___testaspnet_vulnweb_com.json"
DEFAULT_OUT_DIR = ROOT / "_runtime_cache" / "replay"

# 域名白名单：环境变量优先于 .env（pydantic-settings 语义），所以无条件覆盖。
TARGET_HOST = "testaspnet.vulnweb.com"
os.environ["ALLOWED_SCOPE"] = TARGET_HOST

from vulnclaw.config import settings  # noqa: E402
from vulnclaw.engines.base import (  # noqa: E402
    find_signature_outside_payload,
    is_likely_reflection,
)
from vulnclaw.engines.framework_zero_day_engines import (  # noqa: E402
    Log4ShellEngine,
    Spring4ShellEngine,
)
from vulnclaw.engines.web_advanced_engines import (  # noqa: E402
    _PROTO_HINTS,
    CssExfiltrationEngine,
)
from vulnclaw.engines.web_xss_engines import XSSEngine  # noqa: E402
from vulnclaw.engines.net_ssrf_engines import SSRFEngine  # noqa: E402
from vulnclaw.engines.input_header_engines import HPPEngine  # noqa: E402
from vulnclaw.engines.deserialization import DeserializationEngine  # noqa: E402
from vulnclaw.engines.dotnet_deserialization import DotNetDeserializationEngine  # noqa: E402
from vulnclaw.engines.input_content_engines import (  # noqa: E402
    FileUploadEngine,
    InfoLeakEngine,
)
from vulnclaw.engines.http_engines import SecurityHeadersEngine  # noqa: E402

# 任务书写的是 `from vulnclaw.core.http import async_get`；仓库实际实现位于
# vulnclaw.core.utils（core/http.py 在本工作树不存在）。两处都试，取到即用。
try:  # pragma: no cover - 路径兼容层
    from vulnclaw.core.http import async_get  # type: ignore  # noqa: E402
    HTTP_LAYER_SRC = "vulnclaw.core.http.async_get"
except ImportError:  # pragma: no cover
    from vulnclaw.core.utils import async_get  # noqa: E402
    HTTP_LAYER_SRC = "vulnclaw.core.utils.async_get"

STILL = "STILL_REPORTS"
NOT = "NOT_REPORTED"
UNMAPPED = "UNMAPPED"
ERROR = "ERROR"


# ---------------------------------------------------------------------------
# 请求计数闸（harness 层，不改 src）
# ---------------------------------------------------------------------------
# 部分引擎的判据方法内部自己发请求（xss / log4shell / hpp / css_exfiltration）。
# 要把「总请求数 ≤ 300」落到实处，必须在 HTTP 出口统一计数：把各 vulnclaw 模块
# 里已经 `from ... import async_get` 绑定的**函数引用**替换成同一个计数包装器
# （模块属性替换，仅在本次进程内生效，源码零改动）。
_BUDGET: Optional["Budget"] = None
_REAL_ASYNC_GET: Any = async_get


async def counted_async_get(*args: Any, **kwargs: Any) -> Any:
    budget = _BUDGET
    if budget is None:
        raise ReplayError("请求计数闸未初始化")
    await budget.take()
    return await _REAL_ASYNC_GET(*args, **kwargs)


def install_request_counter() -> None:
    """把所有已加载的 vulnclaw 模块里的 async_get 引用换成计数包装器。"""
    import vulnclaw.core.utils as _u

    _u.async_get = counted_async_get  # type: ignore[assignment]
    for name, mod in list(sys.modules.items()):
        if not name.startswith("vulnclaw") or mod is None:
            continue
        if getattr(mod, "async_get", None) is not None and callable(getattr(mod, "async_get")):
            setattr(mod, "async_get", counted_async_get)


def disable_oob_channel() -> None:
    """离线回放不接入带外基础设施：OOB 线一律按「无回调通道」处理。

    否则 Log4ShellEngine.check 会去注册 interactsh / 申请 webhook.site token
    （本机实测 45s + 50 次工具失败），既超出靶场白名单，也污染回放耗时。
    这是**运行环境开关**，不改变任何判据代码：判据在「通道不可用」时的既有语义
    就是 fail-closed 返回 None。
    """
    try:
        from vulnclaw.core import oob_channel as _oc

        async def _no_probe(self, scheme: str = "https"):  # noqa: ANN001
            return None

        _oc.OOBChannel.make_probe = _no_probe  # type: ignore[assignment]
    except Exception:  # noqa: BLE001 - OOB 模块缺失时无需处理
        pass


# ---------------------------------------------------------------------------
# 请求预算 / 并发闸
# ---------------------------------------------------------------------------
class BudgetExceeded(RuntimeError):
    """请求预算耗尽。"""


class ReplayError(RuntimeError):
    """取响应/复算过程中的可归因失败（→ verdict=ERROR）。"""


class Budget:
    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.used = 0
        self._lock = asyncio.Lock()

    async def take(self) -> None:
        async with self._lock:
            if self.used >= self.cap:
                raise BudgetExceeded(f"请求预算耗尽（上限 {self.cap}）")
            self.used += 1


def _err(e: BaseException) -> str:
    """异常类型 + 首行，用于 ERROR 记录。"""
    first = (str(e) or "").splitlines()[0] if str(e) else ""
    return f"{type(e).__name__}: {first[:200]}"


def _in_scope(url: str) -> bool:
    try:
        return (urlsplit(url).hostname or "").lower() == TARGET_HOST
    except Exception:  # noqa: BLE001 - 畸形 URL 无法解析主机名 ⇒ 判不在白名单
        return False


_TRANSPORT_PREFIXES = ("[REQUEST-", "Blocked by egress", "Blocked by SSRF")


async def fetch(
    url: str,
    session: Any,
    budget: Budget,
    sem: asyncio.Semaphore,
) -> Tuple[Tuple[int, str, Dict], float]:
    """取一次响应；返回 ((status, text, headers), 耗时秒)。"""
    if not url:
        raise ReplayError("空 URL，无法取响应")
    if not _in_scope(url):
        raise ReplayError(f"URL 超出白名单 {TARGET_HOST}: {url}")
    async with sem:
        t0 = time.monotonic()
        resp = await counted_async_get(url, session=session, timeout=settings.timeout, no_retry=True)
        elapsed = time.monotonic() - t0
    if not isinstance(resp, tuple) or len(resp) < 2:
        raise ReplayError(f"HTTP 层返回非预期结构: {type(resp).__name__}")
    status = resp[0]
    text = resp[1] if isinstance(resp[1], str) else (resp[1] or "")
    headers = resp[2] if len(resp) > 2 and resp[2] else {}
    text_s = text or ""
    if not isinstance(status, int) or status <= 0:
        raise ReplayError(f"取响应失败 status={status} body={text_s[:120]!r}")
    if text_s.lstrip().startswith(_TRANSPORT_PREFIXES):
        raise ReplayError(f"控制面哨兵响应 status={status} body={text_s[:120]!r}")
    return (status, text_s, headers), elapsed


# ---------------------------------------------------------------------------
# finding 解析
# ---------------------------------------------------------------------------
def _report_target(doc: Dict) -> str:
    t = str(doc.get("target") or "").strip()
    if t and "://" not in t:
        t = "http://" + t
    if not t:
        t = f"http://{TARGET_HOST}"
    p = urlsplit(t)
    return f"{p.scheme or 'http'}://{p.netloc or TARGET_HOST}"


def _finding_url(f: Dict, root: str) -> str:
    u = str(f.get("url") or "").strip()
    return u or root


def _build_url(base_url: str, param: str, value: str) -> str:
    """把 param 的值替换为 value（复用仓库 build_attack_url，语义一致）。"""
    from vulnclaw.core.utils import build_attack_url

    r = build_attack_url(base_url, param, value, "")
    # build_attack_url 会补 https；靶场是 http，避免 scheme 漂移
    if base_url.startswith("http://") and r.startswith("https://"):
        r = "http://" + r[len("https://"):]
    return r


def _jsonl_record(
    idx: int,
    f: Dict,
    verdict: str,
    new_sev: Optional[str],
    new_conf: Optional[str],
    criterion: str,
    note: str,
) -> Dict[str, Any]:
    return {
        "idx": idx,
        "engine": f.get("engine"),
        "type": f.get("type"),
        "url": f.get("url"),
        "param": f.get("parameter"),
        "payload": f.get("payload"),
        "verdict": verdict,
        "new_severity": new_sev,
        "new_confidence": new_conf,
        "criterion": criterion,
        "note": note,
    }


# ---------------------------------------------------------------------------
# 判据分派
# ---------------------------------------------------------------------------
class Replayer:
    def __init__(self, session: Any, budget: Budget, sem: asyncio.Semaphore) -> None:
        self.session = session
        self.budget = budget
        self.sem = sem
        self.cache: Dict[str, Tuple[Tuple[int, str, Dict], float]] = {}
        self.cache_lock = asyncio.Lock()

    async def fetch_cached(self, url: str) -> Tuple[int, str, Dict]:
        """同一 URL 的 GET 只取一次（不影响判据语义，省预算）。"""
        async with self.cache_lock:
            hit = self.cache.get(url)
        if hit is not None:
            return hit[0]
        resp, _dt = await fetch(url, self.session, self.budget, self.sem)
        async with self.cache_lock:
            self.cache[url] = (resp, _dt)
        return resp

    # ---- 主分派 ---------------------------------------------------------
    async def judge(self, idx: int, f: Dict, root: str) -> Dict[str, Any]:
        engine = (f.get("engine") or "").strip()
        ftype = str(f.get("type") or "")
        param = str(f.get("parameter") or "").strip()
        payload = f.get("payload")
        url = _finding_url(f, root)

        # 无参数/无载荷的"安全头 + 信息泄露 + 目录"族：按响应头直接复算
        if engine in ("", "None", None):
            return await self._judge_header_family(idx, f, ftype, url, root)

        if not payload:
            # 「文件上传端点发现」是端点存活类 finding：历史本就无 payload，
            # 判据 = 端点存活 + 上传表单语义（_judge_upload），不依赖历史载荷。
            # 放行到生产同款判据复算，而不是像其它无载荷记录一样落 UNMAPPED。
            if engine == "file_upload" and ftype == "文件上传端点发现":
                try:
                    base_resp = await self.fetch_cached(url)
                except BudgetExceeded as e:
                    return _jsonl_record(idx, f, ERROR, None, None, "file_upload",
                                         f"预算中断: {_err(e)}")
                except Exception as e:  # noqa: BLE001 - 单条回放异常降级为 ERROR
                    return _jsonl_record(idx, f, ERROR, None, None, "file_upload",
                                         f"取响应失败: {_err(e)}")
                return self._judge_upload(idx, f, url, param, base_resp[1] or "")
            return _jsonl_record(
                idx, f, UNMAPPED, None, None,
                "无对应判据",
                f"历史记录 payload 为空（type={ftype}），无法构造精确重放腿；"
                f"当前代码中亦无产出该 type 的判据函数",
            )

        # 两条腿：基线（参数值换 benign `1`）+ 攻击（历史 payload 精确重放）
        base_url = _build_url(url, param, "1") if param else url
        atk_url = _build_url(url, param, str(payload)) if param else url
        try:
            base_resp, _ = await fetch(base_url, self.session, self.budget, self.sem)
            if atk_url == base_url:
                atk_resp = base_resp
            else:
                atk_resp, _ = await fetch(atk_url, self.session, self.budget, self.sem)
        except BudgetExceeded as e:
            return _jsonl_record(idx, f, ERROR, None, None, engine, f"预算中断: {_err(e)}")
        except Exception as e:  # noqa: BLE001 - 单条回放任何异常降级为 ERROR 记录，不中断整批
            return _jsonl_record(idx, f, ERROR, None, None, engine, f"取响应失败: {_err(e)}")

        base_text = base_resp[1] or ""
        atk_text = atk_resp[1] or ""

        try:
            if engine == "spring4shell":
                return self._judge_spring(idx, f, base_text, atk_text, str(payload))
            if engine == "prototype_pollution":
                return self._judge_proto(idx, f, base_text, atk_text, str(payload))
            if engine == "ssrf":
                return self._judge_ssrf(idx, f, base_resp, atk_resp, str(payload))
            if engine == "deserialization":
                return self._judge_deser(idx, f, base_text, atk_text, str(payload))
            if engine == "dotnet_deserialization":
                return self._judge_dotnet(idx, f, base_text, atk_text, str(payload))
            if engine == "file_upload":
                return self._judge_upload(idx, f, url, param, base_text)
            if engine == "xss":
                return await self._judge_xss(idx, f, url, param, str(payload), base_resp)
            if engine == "hpp":
                return await self._judge_passthrough(
                    idx, f, "hpp", HPPEngine(), url, param, base_resp)
            if engine == "log4shell":
                return await self._judge_log4shell(idx, f, url, param, base_resp)
            if engine == "css_exfiltration":
                return await self._judge_passthrough(
                    idx, f, "css_exfiltration", CssExfiltrationEngine(), url, param, base_resp)
        except BudgetExceeded as e:
            return _jsonl_record(idx, f, ERROR, None, None, engine, f"预算中断: {_err(e)}")
        except Exception as e:  # noqa: BLE001 - 单条回放任何异常降级为 ERROR 记录，不中断整批
            return _jsonl_record(idx, f, ERROR, None, None, engine, f"复算抛错: {_err(e)}")

        return _jsonl_record(
            idx, f, UNMAPPED, None, None, "无对应判据",
            f"当前代码中找不到 engine={engine!r} 的判据函数/探针方法",
        )

    # -- spring4shell ----------------------------------------------------
    def _judge_spring(self, idx, f, base_text, atk_text, payload) -> Dict[str, Any]:
        eng = Spring4ShellEngine()
        criterion = (
            "Spring4ShellEngine.check → find_signature_outside_payload(text, "
            "S4S_ERROR_PATTERNS, payload) 且命中词不在基线内"
        )
        sig = find_signature_outside_payload(atk_text, eng.S4S_ERROR_PATTERNS, payload)
        if sig and sig.lower() not in base_text.lower():
            return _jsonl_record(
                idx, f, STILL, "High", "medium", criterion,
                f"响应在 payload 反射区间之外出现 Spring 专有解析特征 {sig!r}",
            )
        echo = is_likely_reflection(atk_text, payload)
        return _jsonl_record(
            idx, f, NOT, None, None, criterion,
            "payload 反射区间外无 Spring 专属解析反馈"
            + ("；响应只是 payload 原文/编码回声（is_likely_reflection=True）" if echo else "")
            + "（S4S_ERROR_PATTERNS 已删掉 invalid character/overflow/bad request 等通用 400 文案）",
        )

    # -- prototype_pollution ---------------------------------------------
    def _judge_proto(self, idx, f, base_text, atk_text, payload) -> Dict[str, Any]:
        criterion = (
            "PrototypePollutionEngine.check → marker 回显且基线无 → "
            "not is_likely_reflection(text, sent_key) → "
            "find_signature_outside_payload(text, _PROTO_HINTS, sent_key)"
        )
        m = re.search(r"vlc_polluted_[0-9a-f]{6,24}", payload)
        marker = m.group(0) if m else payload[:40]
        if marker not in atk_text:
            return _jsonl_record(idx, f, NOT, None, None, criterion,
                                 f"唯一 marker {marker} 未在攻击腿响应中出现")
        if marker in base_text:
            return _jsonl_record(idx, f, NOT, None, None, criterion,
                                 f"基线腿即含 marker {marker}，不构成注入证据")
        if is_likely_reflection(atk_text, payload):
            return _jsonl_record(
                idx, f, NOT, None, None, criterion,
                "marker 命中但响应只是 payload 回声（is_likely_reflection=True），"
                "__proto__/prototype 出现在反射区间内 ⇒ 不计证据",
            )
        sig = find_signature_outside_payload(atk_text, _PROTO_HINTS, payload)
        if sig:
            return _jsonl_record(
                idx, f, STILL, "Low", "low", criterion,
                f"marker 回显且 {sig!r} 出现在 payload 反射区间之外（主判据命中；"
                f"未复算 check() 内 _verify_pollution 二次验证腿）",
            )
        return _jsonl_record(idx, f, NOT, None, None, criterion,
                             "marker 回显但 _PROTO_HINTS 只出现在 payload 反射区间内")

    # -- ssrf ------------------------------------------------------------
    def _judge_ssrf(self, idx, f, base_resp, atk_resp, payload) -> Dict[str, Any]:
        eng = SSRFEngine()
        criterion = (
            "SSRFEngine.check → _strip_payload_refl → _has_ssrf_indicator / "
            "_is_cloud_metadata / _ssrf_reply_evidence(+has_response_diff)"
        )
        atk_text = atk_resp[1] or ""
        stripped = eng._strip_payload_refl(atk_text, payload)
        if eng._has_ssrf_indicator(stripped):
            return _jsonl_record(idx, f, STILL, "High", "high", criterion,
                                 "剥离 payload 反射后仍命中内网服务回显特征")
        if eng._is_cloud_metadata(stripped):
            return _jsonl_record(idx, f, STILL, "High", "high", criterion,
                                 "剥离 payload 反射后仍命中云元数据键特征")
        has_diff, ratio = eng.has_response_diff(
            base_resp, (atk_resp[0], atk_text, {}), threshold=0.3)
        if has_diff and len(atk_text) > 100:
            ev = eng._ssrf_reply_evidence(atk_text, payload)
            if ev:
                return _jsonl_record(
                    idx, f, STILL, "Medium", "medium", criterion,
                    f"长度差异 {ratio:.1%} 且命中内网回显特征 {str(ev)[:80]}"
                    "（引擎该分支未显式写 severity，按 confidence='中' 记 Medium）",
                )
            return _jsonl_record(
                idx, f, NOT, None, None, criterion,
                f"长度差异 {ratio:.1%} 但无内网回显特征 ⇒ 长度变化不再单独判 SSRF（fail-closed）",
            )
        return _jsonl_record(idx, f, NOT, None, None, criterion,
                             "无内网回显/云元数据特征，且无可用长度差异")

    # -- 反序列化（多栈）--------------------------------------------------
    def _judge_deser(self, idx, f, base_text, atk_text, payload) -> Dict[str, Any]:
        eng = DeserializationEngine()
        criterion = (
            "DeserializationEngine.check → _match_error_sig(text, 'node', "
            "payload=payload, baseline_text=基线)：签名专有化 + 反射排除 + 基线差分"
        )
        hit = eng._match_error_sig(atk_text, "node", payload=payload, baseline_text=base_text)
        if hit:
            return _jsonl_record(idx, f, STILL, "High", "high", criterion,
                                 "node 栈反序列化错误签名命中（反射/基线差分三层把关后仍成立）")
        return _jsonl_record(
            idx, f, NOT, None, None, criterion,
            "三层把关后不成立：签名表已剔除通用 JSON/JS 错误词，且 payload 反射被排除、基线已含同签名",
        )

    # -- .NET 反序列化 -----------------------------------------------------
    def _judge_dotnet(self, idx, f, base_text, atk_text, payload) -> Dict[str, Any]:
        eng = DotNetDeserializationEngine()
        criterion = (
            "DotNetDeserializationEngine.check → _match_error_sig(text, payload)："
            "DOTNET_ERROR_SIGS 且签名出现次数 > payload 出现次数（K3 反射失真守卫）"
        )
        if eng._match_error_sig(atk_text, payload=payload):
            return _jsonl_record(idx, f, STILL, "High", "high", criterion,
                                 "DOTNET_ERROR_SIGS 命中且次数多于 payload 自身出现次数")
        return _jsonl_record(
            idx, f, NOT, None, None, criterion,
            "签名未命中，或命中次数未超过 payload 自身出现次数"
            "（payload 被原样反射 ⇒ K3 判为反射失真，不算反序列化证据）",
        )

    # -- 文件上传端点发现 --------------------------------------------------
    def _judge_upload(self, idx, f, url, param, base_text) -> Dict[str, Any]:
        criterion = (
            "FileUploadEngine.check 端点发现前置判据 → 强路径词 "
            "(upload/import/avatar/attachment/上传) 或上传语义参数名；"
            "仅路径命中时还需 multipart/form-data 或 <input type=file"
        )
        url_lower = url.lower()
        path_part = url_lower.split("?")[0]
        strong_path_keywords = ["upload", "import", "avatar", "attachment", "上传"]
        upload_param_names = {
            "file", "files", "upload", "uploadedfile", "userfile", "attachment",
            "avatar", "image", "photo", "picture", "media", "importfile", "myfile",
        }
        path_hit = any(kw in path_part for kw in strong_path_keywords)
        param_hit = str(param or "").strip().lower() in upload_param_names
        if not (path_hit or param_hit):
            return _jsonl_record(idx, f, NOT, None, None, criterion,
                                 "路径无强上传语义词、参数名也不在上传语义集 ⇒ 不判端点（2026-10-30 收紧）")
        if path_hit and not param_hit:
            has_form = bool(
                re.search(r'(?i)<form[^>]+enctype\s*=\s*["\']?multipart/form-data', base_text)
                or re.search(r'(?i)<input[^>]+type\s*=\s*["\']?file', base_text)
            )
            if not has_form:
                return _jsonl_record(idx, f, NOT, None, None, criterion,
                                     "路径词命中但基线页无上传表单且参数名非上传语义 ⇒ 不判端点")
        return _jsonl_record(
            idx, f, STILL, "Info", "信息", criterion,
            f"param={param!r} 命中上传语义参数名集（判定 dict 未写 severity/confidence，"
            f"引擎 confidence='信息'；仅复算端点发现判据，不含上传实测）",
        )

    # -- XSS（探针型，调用引擎自身的 payload 判定方法）---------------------
    async def _judge_xss(self, idx, f, url, param, payload, base_resp) -> Dict[str, Any]:
        eng = XSSEngine()
        criterion = (
            "XSSEngine._test_xss_payload → _is_xss_reflected（结构反射 + 上下文可达性 / 层3 "
            "事件处理器形态）→ _has_js_execution → has_response_diff"
        )
        res = await eng._test_xss_payload(
            url, param, payload, "replay", base_resp, "", self.session)
        if not res:
            return _jsonl_record(
                idx, f, NOT, None, None, criterion,
                "反射被 HTML 实体/JSON/URL 编码破坏（_payload_echo_state=neutralized）、"
                "或落在注释/script 字符串内不可逃逸、或无 JS 执行特征且长度无差 ⇒ 不判",
            )
        cur_type = str(res.get("type") or "")
        return _jsonl_record(
            idx, f, STILL, res.get("severity"), res.get("confidence"), criterion,
            f"当前判据产出：{cur_type}（浏览器执行验证在离线回放中关闭，未计入 Critical 升级）",
        )

    # -- 探针型通用包装（hpp / css_exfiltration：check() 自带请求）---------
    async def _judge_passthrough(
        self, idx, f, engine_name, eng: Any, url, param, base_resp,
    ) -> Dict[str, Any]:
        criterion = f"{type(eng).__name__}.check()（当前判据原样调用，基线响应由本脚本提供）"
        res = await eng.check(url, param, base_resp, "", self.session)
        if not res:
            return _jsonl_record(
                idx, f, NOT, None, None, criterion,
                "check() 返回 None：注入腿未命中该引擎当前判据"
                + ("（HPP：marker 未回显且响应无 200→非200/差异>35% 的变化）"
                   if engine_name == "hpp" else
                   "（CSS：基线无 CSS 值上下文，或注入腿的 CSS 上下文非'活'⇒ 判为自我证明）"),
            )
        return _jsonl_record(
            idx, f, STILL, res.get("severity"), res.get("confidence"), criterion,
            f"当前判据产出：{res.get('type')}（engine_confidence={res.get('engine_confidence')}）",
        )

    # -- log4shell（时间差分线需多次采样，必须走 check()）-------------------
    async def _judge_log4shell(self, idx, f, url, param, base_resp) -> Dict[str, Any]:
        eng = Log4ShellEngine()
        criterion = (
            "Log4ShellEngine.check → 5 条 lookup 回显线 + JNDI 时间差分线"
            "（基线/攻击各采样 JNDI_TIME_SAMPLES=3 取中位数，攻击样本须 ≥"
            "JNDI_TIME_MIN_HITS=2 次 > 基线中位数+JNDI_TIME_DELTA_S=2.0s 且 ≥2.5s）"
            " + OOB 带外线"
        )
        deadline = time.monotonic() + 180.0
        res = await eng.check(url, param, base_resp, "", self.session, deadline=deadline)
        if not res:
            return _jsonl_record(
                idx, f, NOT, None, None, criterion,
                "check() 返回 None：lookup 回显线未命中、时间差分线样本不足或未达 "
                "3 次采样 ≥2/3 超阈的门槛、OOB 线无回连"
                "（历史『单次 3.04s 差分』口径已被 fail-closed 取代）",
            )
        return _jsonl_record(
            idx, f, STILL, res.get("severity"), res.get("confidence"), criterion,
            f"当前判据产出：{res.get('type')}（engine_confidence={res.get('engine_confidence')}）",
        )

    # -- 安全头 / 信息泄露 / 目录 / 无载荷 XSS ------------------------------
    async def _judge_header_family(self, idx, f, ftype, url, root) -> Dict[str, Any]:
        crit_scan = (
            "SecurityHeadersEngine.scan → 只对 2xx 响应检查 SECURITY_HEADERS"
            "（2026-11-08：404/403/5xx 错误页不再判缺头）"
        )

        # 1) 历史 missing_security_headers（当初跑在 /probe 404 页上）
        if ftype == "missing_security_headers":
            try:
                resp = await self.fetch_cached(url)
            except BudgetExceeded as e:
                return _jsonl_record(idx, f, ERROR, None, None, crit_scan, f"预算中断: {_err(e)}")
            except Exception as e:  # noqa: BLE001 - 单条回放任何异常降级为 ERROR 记录，不中断整批
                return _jsonl_record(idx, f, ERROR, None, None, crit_scan, f"取响应失败: {_err(e)}")
            status = resp[0]
            if not (200 <= int(status) < 300):
                return _jsonl_record(
                    idx, f, NOT, None, None,
                    crit_scan + " + SecurityHeadersEngine._check_security_header",
                    f"该 URL 当前返回 HTTP {status}（非 2xx），错误页缺头不再计入 ⇒ 不报",
                )
            eng = SecurityHeadersEngine()
            hits = []
            for hname, cfg in eng.SECURITY_HEADERS.items():
                got = eng._check_security_header(hname, resp[2].get(hname, ""), cfg)
                if got:
                    hits.append(got)
            if hits:
                worst = hits[0]
                return _jsonl_record(
                    idx, f, STILL, worst.get("severity"), None, crit_scan,
                    f"2xx 响应下仍缺 {len(hits)} 个安全头，首条={worst.get('type')}")
            return _jsonl_record(idx, f, NOT, None, None, crit_scan, "2xx 且安全头齐全")

        # 2) 「缺少安全头: X」/「建议添加安全头: X」
        m = re.match(r"^(?:缺少安全头|建议添加安全头):\s*(.+)$", ftype)
        if m:
            hname = m.group(1).strip()
            crit = (f"SecurityHeadersEngine._check_security_header({hname!r}, value, "
                    f"SECURITY_HEADERS[{hname!r}])")
            cfg = SecurityHeadersEngine.SECURITY_HEADERS.get(hname)
            if cfg is None:
                return _jsonl_record(idx, f, UNMAPPED, None, None, "无对应判据",
                                     f"SECURITY_HEADERS 常量里已无 {hname!r} 这一项")
            try:
                resp = await self.fetch_cached(root)
            except BudgetExceeded as e:
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"预算中断: {_err(e)}")
            except Exception as e:  # noqa: BLE001 - 单条回放任何异常降级为 ERROR 记录，不中断整批
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"取响应失败: {_err(e)}")
            if not (200 <= int(resp[0]) < 300):
                return _jsonl_record(idx, f, NOT, None, None, crit,
                                     f"根路径当前返回 HTTP {resp[0]}（非 2xx），不参与安全头判定")
            got = SecurityHeadersEngine()._check_security_header(
                hname, resp[2].get(hname, ""), cfg)
            if got:
                return _jsonl_record(idx, f, STILL, got.get("severity"), None, crit,
                                     f"当前响应头仍命中：{got.get('type')} / {got.get('evidence')}")
            return _jsonl_record(idx, f, NOT, None, None, crit,
                                 f"当前响应已带 {hname}（或配置达标）⇒ 不报")

        # 3) Security Headers 综合评分
        if ftype == "Security Headers 综合评分":
            crit = "SecurityHeadersEngine.scan 的评分聚合（score 100 - 逐项扣分；severity 按分数分档）"
            try:
                resp = await self.fetch_cached(root)
            except BudgetExceeded as e:
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"预算中断: {_err(e)}")
            except Exception as e:  # noqa: BLE001 - 单条回放任何异常降级为 ERROR 记录，不中断整批
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"取响应失败: {_err(e)}")
            if not (200 <= int(resp[0]) < 300):
                return _jsonl_record(idx, f, NOT, None, None, crit,
                                     f"根路径 HTTP {resp[0]} 非 2xx ⇒ 评分检查不执行")
            eng = SecurityHeadersEngine()
            score, n = 100, 0
            for hname, cfg in eng.SECURITY_HEADERS.items():
                got = eng._check_security_header(hname, resp[2].get(hname, ""), cfg)
                if not got:
                    continue
                n += 1
                sev = got.get("severity")
                score -= (30 if sev == "Critical" else 20 if sev == "High"
                          else 10 if sev == "Medium" else 5)
            score = max(0, score)
            if n == 0:
                return _jsonl_record(idx, f, NOT, None, None, crit,
                                     "评分 100/100，无 findings ⇒ 不报综合评分")
            sev = ("High" if score < 60 else "Medium" if score < 80
                   else "Low" if score < 90 else "Info")
            return _jsonl_record(
                idx, f, STILL, sev, None, crit,
                f"复算 score={score}/100，{n} 项 header 不达标 ⇒ 综合评分 finding 仍产出（severity={sev}）")

        # 4) Cache-Control 缺乏缓存控制
        if ftype == "Cache-Control 缺乏缓存控制":
            crit = "SecurityHeadersEngine._check_security_header('Cache-Control', value, config)"
            cfg = SecurityHeadersEngine.SECURITY_HEADERS["Cache-Control"]
            try:
                resp = await self.fetch_cached(root)
            except BudgetExceeded as e:
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"预算中断: {_err(e)}")
            except Exception as e:  # noqa: BLE001 - 单条回放任何异常降级为 ERROR 记录，不中断整批
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"取响应失败: {_err(e)}")
            got = SecurityHeadersEngine()._check_security_header(
                "Cache-Control", resp[2].get("Cache-Control", ""), cfg)
            if got:
                return _jsonl_record(idx, f, STILL, got.get("severity"), None, crit,
                                     f"当前 Cache-Control={resp[2].get('Cache-Control', '')!r} "
                                     f"仍无 no-cache/no-store")
            return _jsonl_record(idx, f, NOT, None, None, crit,
                                 f"当前 Cache-Control={resp[2].get('Cache-Control', '')!r} "
                                 f"已含 no-cache/no-store ⇒ 不报")

        # 5) ASP.NET 版本泄露 / X-Powered-By 头泄露技术栈
        if ftype in ("ASP.NET 版本泄露", "X-Powered-By 头泄露技术栈", "Server 头版本泄露"):
            crit = "InfoLeakEngine._check_header_leaks(headers)（按当前响应头复算）"
            try:
                resp = await self.fetch_cached(root)
            except BudgetExceeded as e:
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"预算中断: {_err(e)}")
            except Exception as e:  # noqa: BLE001 - 单条回放任何异常降级为 ERROR 记录，不中断整批
                return _jsonl_record(idx, f, ERROR, None, None, crit, f"取响应失败: {_err(e)}")
            leaks = InfoLeakEngine()._check_header_leaks(resp[2])
            hit = [x for x in leaks if x.get("type") == ftype]
            if hit:
                return _jsonl_record(idx, f, STILL, hit[0].get("severity"), None, crit,
                                     f"当前响应头仍命中：{hit[0].get('evidence')}")
            return _jsonl_record(idx, f, NOT, None, None, crit,
                                 "当前响应头已无该泄露项 ⇒ 不报")

        # 6) 目录发现（ffuf 链路）→ 端点存活判据离线复算（见 _judge_directory）
        if ftype.startswith("发现目录"):
            return await self._judge_directory(idx, f, ftype, url, root)

        # 7) 已废弃的 legacy「XSS跨站脚本」→ 显式处理「无 payload 可重放」（见 _judge_legacy_xss）
        if ftype == "XSS跨站脚本":
            return await self._judge_legacy_xss(idx, f, url, f.get("parameter"))

        return _jsonl_record(idx, f, UNMAPPED, None, None, "无对应判据",
                             f"type={ftype!r} 在现有判据里找不到可复算入口")

    # -- 目录发现（ffuf 链路 → 端点存活判据离线复算）----------------------
    async def _judge_directory(self, idx, f, ftype, url, root) -> Dict[str, Any]:
        """复用生产同款端点可达判据，复算「该路径现在是否仍是可发现的目录/端点」。

        链路：phases_recon.recon_ffuf → directory_ffuf.run_ffuf_async（子进程字典爆破），
        其官方降级端点探测是 recon.probe_wellknown_paths（_FFUF_FALLBACK_PATH）。
        判据全部落在本次实测响应的「值/行为」上：
          1. 对历史 url 只取一次 GET 响应（fetch_cached，不爆破、不照抄历史 type）；
          2. 用 directory_ffuf._parse_ffuf_stdout_rows 把 (url, status) 归一成
             ffuf 命中行的 (path, status) 语义，确认状态码经生产解析器认可；
          3. 用 recon.WELLKNOWN_REACHABLE_STATUS（probe_wellknown_paths 的同一张
             可达表）+ recon._errpage_has_signal（5xx 错误页技术栈签名内容判据）
             判「可发现」；
          4. 2xx 还要求响应体非空（排除空壳 200）。
        结论不读历史 evidence，只由本次实测响应决定。
        """
        # 函数内 import：vuln_scanner/recon 的包拓扑存在反向 import 风险，
        # 与 directory_ffuf.py 自己的约定一致，避免把循环依赖带进导入期。
        from vulnclaw.modules.recon import WELLKNOWN_REACHABLE_STATUS, _errpage_has_signal
        from vulnclaw.modules.vuln_scanner.directory_ffuf import _parse_ffuf_stdout_rows

        criterion = (
            "directory_ffuf._parse_ffuf_stdout_rows（归一 ffuf 命中行状态）→ "
            "recon.WELLKNOWN_REACHABLE_STATUS（probe_wellknown_paths 端点可达口径）"
            " + recon._errpage_has_signal（5xx 错误页内容判据）+ 2xx 响应体非空"
        )
        try:
            resp = await self.fetch_cached(url)
        except BudgetExceeded as e:
            return _jsonl_record(idx, f, ERROR, None, None, criterion, f"预算中断: {_err(e)}")
        except Exception as e:  # noqa: BLE001 - 单条回放异常降级为 ERROR
            return _jsonl_record(idx, f, ERROR, None, None, criterion, f"取响应失败: {_err(e)}")
        status_i, text = resp[0], resp[1] or ""
        try:
            status = int(status_i)
        except (TypeError, ValueError):
            return _jsonl_record(idx, f, ERROR, None, None, criterion,
                                 f"响应状态码非整数: {status_i!r}")

        # 生产同款解析函数：把本次实测 (url, status) 当作一条 ffuf 命中行归一，
        # 状态码必须由目录探测链路自己的解析器认可，不另写一套正则。
        ffuf_line = f"{url}  [Status: {status}, Size: {len(text)}, Words: 0, Lines: 0]"
        rows = _parse_ffuf_stdout_rows(ffuf_line)
        parsed_status = rows[0][1] if rows else None
        if parsed_status != status:
            return _jsonl_record(
                idx, f, ERROR, None, None, criterion,
                f"directory_ffuf._parse_ffuf_stdout_rows 未认可该响应状态 "
                f"(rows={rows!r}, 实测 status={status})")

        body_has_content = bool(text.strip())
        # 2xx 需响应体非空才算「可发现的页面」；3xx/401/403 本身即端点存在信号。
        content_ok = (not (200 <= status < 300)) or body_has_content
        err_signal = bool(status >= 500 and _errpage_has_signal(text))
        discoverable = (status in WELLKNOWN_REACHABLE_STATUS and content_ok) or err_signal

        if discoverable:
            return _jsonl_record(
                idx, f, STILL, "Info", None, criterion,
                f"本次实测 HTTP {status}（经 _parse_ffuf_stdout_rows 归一）命中 "
                f"WELLKNOWN_REACHABLE_STATUS={WELLKNOWN_REACHABLE_STATUS}，"
                f"响应体{'非空' if body_has_content else '为 3xx/4xx 端点存在信号'}"
                f"{' + 5xx 错误页技术栈签名' if err_signal else ''} ⇒ 端点探测"
                f"当前仍会把该路径判为可发现的目录/端点（复算，非照抄历史 type）")
        return _jsonl_record(
            idx, f, NOT, None, None, criterion,
            f"本次实测 HTTP {status} 不在 WELLKNOWN_REACHABLE_STATUS="
            f"{WELLKNOWN_REACHABLE_STATUS} 且无 5xx 错误页技术栈签名 ⇒ 端点探测"
            f"当前不会产出该路径（不可发现）",
        )

    # -- 已废弃的 legacy「XSS跨站脚本」（无 payload）-----------------------
    async def _judge_legacy_xss(self, idx, f, url, param) -> Dict[str, Any]:
        """历史 type『XSS跨站脚本』已废弃 + 历史 payload 为空 ⇒ 显式判 NOT。

        判据落在「行为」上：用当前 XSSEngine._is_param_reflected 对该 url/param
        做一次真实反射预筛（生产同款函数，发一次探针请求，计入预算），把实测结果
        写进 note。无 payload 时按现行 XSSEngine 判据不产出该 type，恒不判 STILL
        （不伪造复核结论、不静默），并写明「type 已废弃 + 无 payload」两个理由。
        若将来历史 payload 非空，则转 _judge_xss → XSSEngine._test_xss_payload
        做精确重放真复核（保留入口，不写死恒 NOT）。
        """
        payload = f.get("payload")
        criterion = (
            "XSSEngine._is_param_reflected(url, param, normal_resp, parsed_query, session)"
            "（当前反射预筛；无 payload ⇒ 不进 _test_xss_payload）"
        )
        if payload:
            try:
                base_resp = await self.fetch_cached(url)
            except BudgetExceeded as e:
                return _jsonl_record(idx, f, ERROR, None, None, criterion, f"预算中断: {_err(e)}")
            except Exception as e:  # noqa: BLE001 - 单条回放异常降级为 ERROR
                return _jsonl_record(idx, f, ERROR, None, None, criterion, f"取响应失败: {_err(e)}")
            return await self._judge_xss(idx, f, url, param, str(payload), base_resp)

        try:
            base_resp = await self.fetch_cached(url)
        except BudgetExceeded as e:
            return _jsonl_record(idx, f, ERROR, None, None, criterion, f"预算中断: {_err(e)}")
        except Exception as e:  # noqa: BLE001 - 单条回放异常降级为 ERROR
            return _jsonl_record(idx, f, ERROR, None, None, criterion, f"取响应失败: {_err(e)}")
        try:
            reflected = await XSSEngine()._is_param_reflected(
                url, param, base_resp, "", self.session)
        except BudgetExceeded:
            raise
        except Exception as e:  # noqa: BLE001 - 探针异常按 fail-closed 如实记，不伪造
            probe_note = f"XSSEngine._is_param_reflected 异常按未反射处理: {_err(e)}"
        else:
            probe_note = f"XSSEngine._is_param_reflected 实测={bool(reflected)}"

        return _jsonl_record(
            idx, f, NOT, None, None, criterion,
            "历史 type『XSS跨站脚本』已废弃（现行 ai/orchestration/batch_processor.py 仅作类别标签，"
            "XSSEngine 不再产出该 type）+ 历史 payload 为空 ⇒ 无载荷可精确重放，"
            "按现行判据不产出该 finding；显式判 NOT_REPORTED（非真复核、不伪造 STILL）。"
            f"旁证：{probe_note}（仅证明当前参数反射态，不构成 XSS 复核结论）。"
            "要真复核需历史 payload 走 _judge_xss → XSSEngine._test_xss_payload。",
        )


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
async def run(args) -> int:
    report = Path(args.report).resolve() if args.report else DEFAULT_REPORT
    out_dir = Path(args.out_dir).resolve() if args.out_dir else DEFAULT_OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    jsonl_path = out_dir / f"replay_{ts}.jsonl"
    md_path = out_dir / f"replay_{ts}.md"

    doc = json.loads(report.read_text(encoding="utf-8"))
    findings = list(doc.get("vulnerabilities") or [])
    if not findings:
        print(f"报告里没有 vulnerabilities: {report}", flush=True)
        return 2
    root = _report_target(doc)

    if args.limit:
        findings = findings[: args.limit]

    # 离线回放不启用浏览器执行验证（会拉起 Playwright，改变回放环境与耗时）；
    # 关闭它只影响「反射型 → Critical」的升级，不影响 _is_xss_reflected 判定本身。
    settings.xss_browser_verify = False
    settings.proxy = None  # --no-proxy 语义：直连

    import aiohttp

    concurrency = max(1, min(4, int(args.concurrency)))
    budget = Budget(int(args.max_requests))
    sem = asyncio.Semaphore(concurrency)
    records: List[Dict[str, Any]] = []

    global _BUDGET
    _BUDGET = budget
    install_request_counter()
    disable_oob_channel()

    print(f"报告: {report}", flush=True)
    print(f"目标: {root} | 白名单: {settings.allowed_scope} | HTTP 层: {HTTP_LAYER_SRC}", flush=True)
    print(f"并发: {concurrency} | 请求预算: {budget.cap} | 条数: {len(findings)}", flush=True)

    async with aiohttp.ClientSession() as session:
        rp = Replayer(session, budget, sem)
        lock = asyncio.Lock()

        async def one(i: int, f: Dict) -> Dict[str, Any]:
            try:
                rec = await rp.judge(i, f, root)
            except BudgetExceeded as e:
                rec = _jsonl_record(i, f, ERROR, None, None, "-", f"预算中断: {_err(e)}")
            except Exception as e:  # noqa: BLE001 - 单条失败不得中断整体
                rec = _jsonl_record(i, f, ERROR, None, None, "-", f"未捕获异常: {_err(e)}")
            async with lock:
                print(
                    f"[{i:02d}/{len(findings)}] {str(rec['engine'] or 'None'):<22} "
                    f"{str(rec['type'])[:34]:<34} -> {rec['verdict']}",
                    flush=True,
                )
            return rec

        records = await asyncio.gather(*(one(i, f) for i, f in enumerate(findings)))

    # ---- 落盘 jsonl ----
    with jsonl_path.open("w", encoding="utf-8", newline="\n") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # ---- 汇总 ----
    stat = {STILL: 0, NOT: 0, UNMAPPED: 0, ERROR: 0}
    for rec in records:
        stat[rec["verdict"]] = stat.get(rec["verdict"], 0) + 1

    by_type: Dict[str, Dict[str, int]] = {}
    for rec in records:
        row = by_type.setdefault(
            str(rec["type"]), {STILL: 0, NOT: 0, UNMAPPED: 0, ERROR: 0, "n": 0})
        row["n"] += 1
        row[rec["verdict"]] += 1

    by_engine: Dict[str, Dict[str, int]] = {}
    for rec in records:
        k = rec["engine"] or "(None/vulnspec)"
        row = by_engine.setdefault(k, {STILL: 0, NOT: 0, UNMAPPED: 0, ERROR: 0, "n": 0})
        row["n"] += 1
        row[rec["verdict"]] += 1

    fail_rate = (stat[ERROR] / len(records) * 100.0) if records else 0.0

    lines: List[str] = []
    lines.append(f"# 历史扫描样本 × 当前判据 离线回放报告（{ts}）\n")
    try:
        report_label = str(report.relative_to(ROOT)).replace(os.sep, "/")
    except ValueError:
        report_label = str(report)
    lines.append(f"- 报告源：`{report_label}`")
    lines.append(f"- 目标：`{root}` ｜ 白名单：`{settings.allowed_scope}` ｜ HTTP 层：`{HTTP_LAYER_SRC}`")
    lines.append(f"- 并发：{concurrency} ｜ 请求预算：{budget.cap} ｜ 实际发请求：**{budget.used}**")
    lines.append(f"- 条数：{len(records)} ｜ STILL_REPORTS **{stat[STILL]}** ｜ "
                 f"NOT_REPORTED **{stat[NOT]}** ｜ UNMAPPED **{stat[UNMAPPED]}** ｜ "
                 f"ERROR **{stat[ERROR]}**")
    lines.append(f"- 失败率（ERROR/总数）：**{fail_rate:.1f}%**")
    lines.append("- 说明：XSS 浏览器执行验证在回放中关闭（`settings.xss_browser_verify=False`），"
                 "只影响反射型→Critical 的升级，不影响反射/JS 判定；代理置空即 `--no-proxy` 直连语义。\n")

    lines.append("## 一、按 type 汇总\n")
    lines.append("| type | 历史条数 | STILL_REPORTS | NOT_REPORTED | UNMAPPED | ERROR |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for t, row in sorted(by_type.items(), key=lambda kv: (-kv[1]["n"], kv[0])):
        lines.append(f"| {t} | {row['n']} | {row[STILL]} | {row[NOT]} | "
                     f"{row[UNMAPPED]} | {row[ERROR]} |")
    lines.append(f"| **合计** | **{len(records)}** | **{stat[STILL]}** | **{stat[NOT]}** | "
                 f"**{stat[UNMAPPED]}** | **{stat[ERROR]}** |\n")

    lines.append("## 二、按引擎分组\n")
    lines.append("| engine | 条数 | STILL_REPORTS | NOT_REPORTED | UNMAPPED | ERROR |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for e, row in sorted(by_engine.items(), key=lambda kv: (-kv[1]["n"], kv[0])):
        lines.append(f"| {e} | {row['n']} | {row[STILL]} | {row[NOT]} | "
                     f"{row[UNMAPPED]} | {row[ERROR]} |")
    lines.append("")

    lines.append("## 三、UNMAPPED 清单与原因\n")
    unmapped = [r for r in records if r["verdict"] == UNMAPPED]
    if not unmapped:
        lines.append("（无）")
    else:
        lines.append("| idx | engine | type | url | 原因 |")
        lines.append("| ---: | --- | --- | --- | --- |")
        for r in unmapped:
            lines.append(f"| {r['idx']} | {r['engine'] or 'None'} | {r['type']} | "
                         f"{r['url']} | {r['note']} |")
    lines.append("")

    lines.append("## 四、ERROR 清单\n")
    errs = [r for r in records if r["verdict"] == ERROR]
    if not errs:
        lines.append("（无）")
    else:
        lines.append("| idx | engine | type | 异常 |")
        lines.append("| ---: | --- | --- | --- |")
        for r in errs:
            lines.append(f"| {r['idx']} | {r['engine'] or 'None'} | {r['type']} | {r['note']} |")
    lines.append("")

    lines.append("## 五、STILL_REPORTS 明细（当前 severity/confidence）\n")
    stills = [r for r in records if r["verdict"] == STILL]
    if not stills:
        lines.append("（无）")
    else:
        lines.append("| idx | engine | type | 新 severity | 新 confidence | 判据 |")
        lines.append("| ---: | --- | --- | --- | --- | --- |")
        for r in stills:
            lines.append(
                f"| {r['idx']} | {r['engine'] or 'None'} | {r['type']} | "
                f"{r['new_severity'] or ''} | {r['new_confidence'] or ''} | {r['criterion']} |"
            )
    lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")

    print("\n=== 汇总 ===", flush=True)
    for k in (STILL, NOT, UNMAPPED, ERROR):
        print(f"  {k:<14} {stat[k]}", flush=True)
    print(f"  请求总数      {budget.used}/{budget.cap}", flush=True)
    print(f"  失败率        {fail_rate:.1f}%", flush=True)
    print(f"jsonl: {jsonl_path}", flush=True)
    print(f"md   : {md_path}", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="历史扫描样本 × 当前判据 离线回放")
    ap.add_argument("--report", default=None, help="历史报告 JSON 路径（默认 baseline 报告）")
    ap.add_argument("--out-dir", default=None, help="产物目录（默认 _runtime_cache/replay）")
    ap.add_argument("--no-proxy", action="store_true",
                    help="直连（等价于不使用代理；本脚本默认即直连）")
    ap.add_argument("--concurrency", type=int, default=4, help="并发上限（会被夹到 ≤4）")
    ap.add_argument("--max-requests", type=int, default=300, help="请求预算上限（默认 300）")
    ap.add_argument("--limit", type=int, default=0, help="只回放前 N 条（0=全部，调试用）")
    args = ap.parse_args()
    if args.no_proxy:
        settings.proxy = None
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())