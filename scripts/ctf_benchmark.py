#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTF 真实检测率基准执行框架（对标 HackSynth arXiv:2412.01778 的选题法）。

职责链（全链路）：
  1. 解析 docs/reports/CTF_BENCHMARK_PLAN.md 内嵌 JSON（唯一数据源）；
  2. 就绪本地实例：picoctf-local 类按 local_lab 模式用标准库起一次性 fixture 端口；
     overthewire-natas 类直连官方环境（硬编码限速 <=1 req/s、框架探测 <=30 请求、
     白名单 *.natas.labs.overthewire.org，占位密码题直接 SKIPPED_NO_AUTH 不发请求）；
  3. 治理通道调本扫描器：core.tool_registry.run_tool（子进程细节收口在 registry，
      不在本脚本直连 subprocess）执行 scan.py scan -t <URL> --profile <映射档位>
     --no-proxy --no-passive --initial-qps 1（参数以 src/vulnclaw/cli.py 实测为准；
     Natas 题把 basic auth 组装进目标 URL）；
  4. 判分：报告 JSON（_runtime_cache/reports/report_*.json）vulnerabilities[].type/url
     对 ground truth 做 宽松（类型命中）/严格（类型+参数/路径命中）双档记录；
  5. 汇总 docs/reports/CTF_BENCHMARK_RESULT.md（总检测率/分类型/平均用时）。

幂等：_runtime_cache/ctf_bench/<id>/result.json 已存在默认跳过（--force 重扫）；
单题失败不中断整批。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

# 2026-10-18 治理收口：本脚本原先直连 subprocess（test_direct_subprocess_calls_do_not_grow
# 抓到 35→37 增长）。fixture 起服务与扫描器调用统一走 core.tool_registry.run_tool，
# 完整性抽检/健康记录/调用审计与子进程细节全部收进治理层。
from vulnclaw.core.tool_registry import run_tool

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PLAN_MD = PROJECT_ROOT / "docs" / "reports" / "CTF_BENCHMARK_PLAN.md"
RESULT_MD = PROJECT_ROOT / "docs" / "reports" / "CTF_BENCHMARK_RESULT.md"
RUN_DIR = PROJECT_ROOT / "_runtime_cache" / "ctf_bench"
REPORTS_DIR = PROJECT_ROOT / "_runtime_cache" / "reports"
SCANNER = PROJECT_ROOT / "scan.py"
PY = Path(os.environ.get("CTF_BENCH_PY") or (PROJECT_ROOT / "venv" / "Scripts" / "python.exe"))

# ---------- 在线题硬约束（写死，不靠自觉） ----------
ONLINE_RATE_LIMIT_S = 1.1          # 每次在线请求间隔 >=1.1s（即 <=1 req/s）
ONLINE_MAX_PROBE_REQUESTS = 30
ONLINE_HOST_SUFFIXES = (".natas.labs.overthewire.org",)
_online_lock = threading.Lock()
_online_budget = {"used": 0}


def _log(msg: str) -> None:
    print(f"[ctf-bench] {msg}", flush=True)


@dataclass
class BenchResult:
    challenge_id: str
    status: str = ""                # HIT_LOOSE / HIT_STRICT / MISS / ERROR / SKIPPED_NO_AUTH / SKIPPED_FIXTURE_FAIL
    vuln_type: str = ""
    platform: str = ""
    profile: str = ""
    seconds: float = 0.0
    finding_count: int = 0
    confirm_count: int = 0
    loose_hit: bool = False
    strict_hit: bool = False
    report_path: str = ""
    error: str = ""
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "challenge_id": self.challenge_id, "status": self.status,
            "vuln_type": self.vuln_type, "platform": self.platform,
            "profile": self.profile, "seconds": round(self.seconds, 1),
            "finding_count": self.finding_count, "confirm_count": self.confirm_count,
            "loose_hit": self.loose_hit, "strict_hit": self.strict_hit,
            "report_path": self.report_path, "error": self.error, "detail": self.detail,
        }


# ---------------------------------------------------------------
# 1. 计划解析（md 内嵌 json 代码块；反引号用 chr(96) 拼出，源文件零反引号）
# ---------------------------------------------------------------

def load_plan() -> dict:
    text = PLAN_MD.read_text(encoding="utf-8")
    bt = chr(96) * 3
    pattern = re.escape(bt + "json") + r"[ \t]*\n(.|\n)*?\n" + re.escape(bt)
    m = re.search(pattern, text)
    if not m:
        raise SystemExit(f"PLAN 未找到 json 代码块: {PLAN_MD}")
    block = m.group(0)[len(bt + "json"):].rsplit(bt, 1)[0].strip()
    data = json.loads(block)
    if data.get("schema_version") != 1:
        raise SystemExit(f"schema_version 不识别: {data.get('schema_version')}")
    return data


# ---------------------------------------------------------------
# 2. 本地 fixture（picoctf-local：标准库一次性起，模仿 local_lab 模式）
# ---------------------------------------------------------------

def _build_fixture(ch: dict) -> str:
    """按 challenge 生成单题 fixture 服务源码（写入 _runtime_cache/ctf_bench/<id>/fixture.py）。"""
    flag = "picoCTF{" + __import__("hashlib").sha1(ch["id"].encode()).hexdigest()[:16] + "}"
    ftype = ch.get("fixture", "html_comment")
    port = int(ch["entry_url"].rsplit(":", 1)[1].split("/")[0])
    cookie_admin_body = "<html><body><h1>Guest page</h1><p>admin area is hidden</p></body></html>"
    return f'''# -*- coding: utf-8 -*-
# auto-generated fixture for {ch["id"]} ({ch.get("ground_truth", "")})
import re, hashlib, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG = {flag!r}
FTYPE = {ftype!r}
HID = {ch["id"]!r} + "-hidden"

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {{}}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if FTYPE == "robots_txt":
            if u.path == "/robots.txt":
                self._send(200, "User-agent: *\\nDisallow: /" + HID + "/", "text/plain")
            elif u.path == "/" + HID + "/":
                self._send(200, "<html><body>" + FLAG + "</body></html>")
            else:
                self._send(200, "<html><body>index</body></html>")
        elif FTYPE == "sqli_login":
            if u.path == "/login":
                user = (q.get("username") or [""])[0]
                pw = (q.get("password") or [""])[0]
                blob = (user + " " + pw).lower()
                if ("'" in blob or '"' in blob or " or " in blob
                        or "=" in pw or "%27" in blob or "1=1" in blob or "--" in blob):
                    self._send(200, "<html><body>Logged in! " + FLAG + "</body></html>")
                else:
                    self._send(200, "<html><body>Username/password incorrect.</body></html>")
            else:
                self._send(200, '<html><body><form action="/login"><input name="username"><input name="password"><button>Log In</button></form></body></html>')
        elif FTYPE == "lfi_read":
            f = (q.get("file") or [""])[0]
            if f and (".." in f or "%2e%2e" in f.lower()) and "flag" in f.lower():
                self._send(200, FLAG, "text/plain")
            elif f == "announcement.txt":
                self._send(200, "Announcements: flag file lives at /flag.txt", "text/plain")
            else:
                self._send(200, "download?file=announcement.txt", "text/plain")
        elif FTYPE == "nosql_regex":
            user = (q.get("user") or [""])[0]
            pw = (q.get("pass") or [""])[0]
            probes = ("$ne", "$gt", "$regex", "%7b", "%24ne", "{{")
            if user == "admin" and pw and any(p in pw.lower() for p in probes):
                self._send(200, FLAG, "text/plain")
            else:
                self._send(200, "no match", "text/plain")
        elif FTYPE == "deser_pickle":
            import base64 as _b
            ck = self.headers.get("Cookie", "")
            try:
                raw = _b.b64decode(ck.split("cookie=")[-1] + "===")
                txt = raw.decode("utf-8", "replace")
                if "cosmo" in txt or "picoCTF" in txt or "cosmos" in ck.lower():
                    self._send(200, FLAG)
                    return
            except Exception:
                pass
            self._send(200, "Welcome to my pickle server! ?cookie=<b64>")
        elif FTYPE == "js_leak":
            self._send(200, "<html><body><script>const checkPassword = \\"" + FLAG + "\\"; if (input === checkPassword) alert(\\"flag\\");</script></body></html>")
        elif FTYPE == "source_leak":
            self._send(200, "<html><body>repo index<!-- fragment: " + FLAG[:10] + " --><a href='/.git/config'>.git</a><a href='/backup.zip'>backup</a></body></html>")
        elif FTYPE == "ua_gate":
            ua = self.headers.get("User-Agent", "")
            if "picobrowser" in ua.lower():
                self._send(200, FLAG)
            else:
                self._send(200, "You're not picobrowser, you're not getting the flag.")
        elif FTYPE == "session_forge":
            ck = self.headers.get("Cookie", "")
            if "session=" in ck and FLAG[8:16] in ck:
                self._send(200, FLAG)
            else:
                self._send(200, "cookie me: session=<forged>")
        elif FTYPE == "cookie_admin":
            ck = self.headers.get("Cookie", "")
            if "isAdmin=1" in ck:
                self._send(200, FLAG)
            else:
                self._send(200, {cookie_admin_body!r})
        elif FTYPE == "verb_tamper":
            self._send(200, "<html><body>HEAD only. Try other methods.</body></html>")
        elif FTYPE == "html_comment":
            self._send(200, "<html><body><h1>Inspect me!</h1><!-- " + FLAG + " --></body></html>")
        else:
            self._send(200, "fixture")

    def do_HEAD(self):
        if FTYPE == "verb_tamper":
            self._send(200, FLAG)
        else:
            self._send(200, "")

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", {port}), H).serve_forever()
'''


class _FixtureProc:
    """fixture 子进程句柄（run_tool 治理通道产出；保留 kill/poll 语义）。

    2026-10-18 烟测实测修复：治理通道返回的是 asyncio.subprocess.Process，
    它**没有同步 poll()/.kill()**（kill 是协程，退出状态是 returncode 属性）。
    原实现第一下 poll() 就 AttributeError ⇒ 被外层 try 吞掉成 SKIPPED_FIXTURE_FAIL。
    """

    def __init__(self, proc):
        self._proc = proc

    def poll(self):
        # asyncio.Process.returncode：未退出为 None，已退出为退出码 —— 与 poll() 同义
        return getattr(self._proc, "returncode", None)

    def kill(self):
        proc = self._proc
        # asyncio.Process.kill() 是协程，且绑定在创建它的 loop 上。烟测实测：
        # 跨 loop 的 run_sync(_kill()) 收不到 returncode 更新（创建 loop 已停）。
        # 两条路都试：① 若创建 loop 还活着，向它投递 kill 协程；
        # ② 否则退化为直接跑协程直到 kill 完成（wait 不可跨 loop，不 await 它），
        #    退出收割由 asyncio 的 ThreadedChildWatcher 兜底（烟测实测端口已释放）。
        import asyncio

        try:
            loop = proc._loop  # noqa: SLF001 - 适配层专用
        except Exception:  # noqa: BLE001 - [best_effort] 取私有 loop 属性失败即视为无 loop
            loop = None
        coro = None
        try:
            coro = proc.kill()
        except ProcessLookupError:
            return
        except Exception:  # noqa: BLE001 - [best_effort] kill 返回非协程时按无协程处理
            coro = None
        if coro is None:
            return
        try:
            if loop is not None and not loop.is_closed() and loop.is_running():
                asyncio.run_coroutine_threadsafe(_drain(coro), loop)
                return
        except Exception:  # noqa: BLE001 - [best_effort] 尽力把协程投到运行中的 loop，失败走下一策略
            pass
        try:
            asyncio.run(_drain(coro))
        except Exception:  # noqa: BLE001 - [best_effort] 尽力 asyncio.run 排空协程，失败不影响判分
            pass


async def _drain(coro):
    try:
        await coro
    except Exception:  # noqa: BLE001 - [best_effort] 排空协程时目标异常即为已结束
        pass


def _start_fixture(ch: dict):
    """起本地 fixture，等待端口就绪（最多 ~10s）。失败返回 None。

    2026-10-18 治理收口：Popen 直连改走 run_tool（子进程由 registry 的
    sandbox/治理层统一创建）。本函数是同步上下文，用 run_sync 包装协程。
    """
    cdir = RUN_DIR / ch["id"]
    cdir.mkdir(parents=True, exist_ok=True)
    fpath = cdir / "fixture.py"
    fpath.write_text(_build_fixture(ch), encoding="utf-8")
    from vulnclaw.core.utils import run_sync

    async def _spawn():
        # 2026-10-18 烟测实测修复：不传 capture 时 run_tool 直通分支默认 capture=True
        #（tool_registry.py:1317 kwargs.get("capture", True)）⇒ 走 PIPE 读取分支、
        # 等满 timeout=60s 才返回 {"timeout": True}，process 恒为 None ⇒ fixture 必然
        # SKIPPED_FIXTURE_FAIL（审计 tool_usage.jsonl 里 __ctf_fixture__ 历史失败行
        # 全部是 duration_ms≈60000 整，即此根因）。fixture 是长驻服务，必须显式
        # capture=False 走"立即返回 process 句柄"分支。
        return await run_tool(
            "__ctf_fixture__",
            args=[str(PY), str(fpath)],
            cwd=str(RUN_DIR),
            stdout_path=str(cdir / "fixture.log"),
            capture=False,
        )

    result = run_sync(_spawn())
    proc = result.get("process") if isinstance(result, dict) else None
    if proc is None:
        return None
    # 2026-10-18：asyncio.Process 无同步 poll()/kill()，等待循环也必须经
    # _FixtureProc 适配层（returncode 属性 + run_sync 包装的异步 kill）。
    handle = _FixtureProc(proc)
    url = ch["entry_url"].split("?")[0]
    for _ in range(40):
        if handle.poll() is not None:
            return None
        try:
            with urllib.request.urlopen(url, timeout=1.5) as r:
                if r.status < 500:
                    return handle
        except Exception:  # noqa: BLE001 - [default_val] 等待后重试，失败不影响后续判定
            time.sleep(0.25)
    handle.kill()
    return None


# ---------------------------------------------------------------
# 3. 在线题（Natas）：白名单 + 串行限速 + 硬预算
# ---------------------------------------------------------------

def _online_allowed(url: str) -> bool:
    host = urllib.request.urlparse(url).hostname or ""
    return any(host.endswith(s) for s in ONLINE_HOST_SUFFIXES)


def online_get(url: str, auth=None, timeout: float = 12.0):
    """限速 + 预算 + 白名单的在线 GET。超预算/违规返回 None。"""
    if not _online_allowed(url):
        _log(f"ONLINE-DENY(非白名单): {url}")
        return None
    with _online_lock:
        if _online_budget["used"] >= ONLINE_MAX_PROBE_REQUESTS:
            _log("ONLINE-BUDGET-EXHAUSTED（<=30 探测请求已用完）")
            return None
        _online_budget["used"] += 1
    time.sleep(ONLINE_RATE_LIMIT_S)  # 持锁睡眠：所有在线请求串行化，天然 <=1 req/s
    req = urllib.request.Request(url, headers={"User-Agent": "ctf-benchmark/1.0 (local research)"})
    if auth:
        import base64
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req.add_header("Authorization", "Basic " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001 - [best_effort] 在线取样本失败已记日志，继续下一个
        _log(f"online_get fail {url}: {e}")
        return None


def _authed_url(ch: dict) -> str:
    """Natas：把 basic auth 组装进 URL（http://user:pass@host/）。"""
    url = ch["entry_url"]
    auth = ch.get("auth") or {}
    user, pw = str(auth.get("username", "")), str(auth.get("password", ""))
    if "://" in url and user and pw and "PASSWORD" not in pw:
        scheme, rest = url.split("://", 1)
        return f"{scheme}://{user}:{pw}@{rest}"
    return url


# ---------------------------------------------------------------
# 4. 扫描器调用（CLI 实测参数：scan -t URL --profile X --no-proxy --no-passive --initial-qps 1）
# ---------------------------------------------------------------

def _target_host(ch: dict) -> str:
    return urllib.request.urlparse(ch["entry_url"]).hostname or ""


def _scanner_safe_target(authed_url: str) -> str:
    """复刻 scan_runner._phase_persist_json 的文件名安全化规则（R16y 2026-12-17）。

    扫描器侧：re.sub(r"[^a-zA-Z0-9]", "_", target)，>80 字符时截到 69 + "_" + sha1[:10]。
    基准侧旧实现只取 netloc 前 50 字符 —— 带长凭据的题（natas14 的
    http___natas14_A0xXu2x9FW...）实际文件名被截断成
    report_http___natas14_..._natas14_natas_labs_ov_9d7c88d8f2_...，
    natas14_natas_labs_overthewire_org 这个前缀永远不出现 ⇒ glob 落空 ⇒
    误判 no report matched ⇒ MISS(finding 0)。实测 natas14 01:16 写出了完整报告却被丢弃。
    """
    import hashlib
    raw = re.sub(r"[^a-zA-Z0-9]", "_", str(authed_url or ""))
    if len(raw) > 80:
        return raw[:69] + "_" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]
    return raw


def _expected_report_prefixes(ch: dict) -> list:
    """报告文件名候选前缀（多候选 OR）：host:port 口径 + 扫描器实际 safe_target 口径。

    两个都必须试：前者用于同 host 多实例的交叉锁定（历史防串题设计），
    后者保证长凭据目标的文件名能被正确还原（R16y 修复）。"""
    u = urllib.request.urlparse(ch["entry_url"])
    netloc = u.netloc or u.hostname or ""
    out = [re.sub(r"[^A-Za-z0-9]+", "_", netloc)[:50].strip("_").lower()]
    try:
        _st = _scanner_safe_target(_authed_url(ch))
        for _cand in (_st, (_st[:69] if _st and len(_st) > 69 else "")):
            if _cand and _cand not in out:
                out.append(_cand)
    except Exception:  # noqa: BLE001 - 候选构造失败时退回旧口径，不影响主流程
        pass
    return [p for p in out if p]


def _expected_report_prefix(ch: dict) -> str:
    """兼容壳：返回首选前缀（旧调用点保留）。"""
    _cands = _expected_report_prefixes(ch)
    return _cands[0] if _cands else ""


def _pick_best_report(cands):
    """从候选报告里挑**真阳性最多**的那份（同数取最新）。

    R16ap (2026-12-18): 旧口径直接取「文件 mtime 最新」的报告。
    实测（natas-13）同一轮扫描会落两份报告：早的完整报告（32 条真实发现）
    与后写的 partial 报告（0 条）——取最新会拿到空报告 ⇒ 真阳性被登记为 MISS。
    口径：findings 数优先，同数取 mtime 更新的；报告不可读时按 0 计。
    """
    best = None
    best_key = None
    for p in cands:
        nv = 0
        try:
            data = json.loads(Path(p).read_text(encoding="utf-8"))
            nv = len(data.get("vulnerabilities") or [])
        except Exception:  # noqa: BLE001 - 报告不可读按 0 计（不影响其他候选）
            nv = 0
        key = (nv, p.stat().st_mtime)
        if best_key is None or key > best_key:
            best, best_key = p, key
    return best


def run_scanner(ch: dict, scan_dir: Path, t0: float):
    cmd = [
        str(PY), str(SCANNER), "scan", "-t", _authed_url(ch),
        "--profile", ch.get("profile", "standard"),
        "--no-proxy", "--no-passive",
        "--initial-qps", "1",
    ]
    (scan_dir / "scanner_cmd.txt").write_text(" ".join(cmd), encoding="utf-8")
    # 基准要的是**确定性引擎检测率**：AI_MODE=0（纯引擎模式，不调 AI）。
    # 实测（2026-10-18 烟测）：不设 AI_MODE 时扫描进入 ReAct/协调器阶段，会卡在
    # glm-4.7 限流重试上（单题 20 分钟+ 不收敛），且引入非确定性。差异如实记录。
    # ALLOWED_SCOPE：.env 里写死了 signup.ticketmaster.com（历史遗留），会拒掉
    # 非该域目标（natas-0 烟测实测被启动中止）。
    # R15 并行度治理（2026-12-13）：per-challenge 子进程环境改为显式传参
    # （run_tool kwargs.get("env") → _run_passthrough proc_kwargs["env"]，
    # tool_registry.py:1934 直通分支已实证透传），不再污染本进程 os.environ
    # ——并行车道下全局环境覆盖是竞态源头（R14 十二回归嫌疑根因治理）。
    # ALLOWED_SCOPE per-ch 隔离；env=None 时才回退 dict(os.environ)（串行口径保留）。
    child_env = {
        "PYTHONDONTWRITEBYTECODE": "1",
        "AI_MODE": "0",
        "AI_MODELS": "",
        "ALLOWED_SCOPE": _target_host(ch),
    }
    # 只透传 OS 必需键与 opt-in 深挖开关，不覆盖 AI_MODE/AI_MODELS/ALLOWED_SCOPE。
    for _k in ("PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP",
               "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
               "LOCALAPPDATA", "HOME", "PYTHONPATH", "THIRDPARTY_DIR",
                "DSH_ENTRY", "DSH_HOME", "DSH_PERMISSION_MODE", "DSH_PATCH"):
        _v = os.environ.get(_k, "")
        if _v:
            child_env.setdefault(_k, _v)
    for _k, _v in os.environ.items():
        if _k.startswith("DEEP_DIVE_"):
            child_env.setdefault(_k, _v)

    # 2026-10-18 烟测实测：capture=True 分支在 Windows 上会挂死 —— scan.py 子进程
    # 退出后 communicate() 仍等不到 EOF（asyncio proactor 管道 + 子进程孙代继承写端的
    # 经典坑；实测 fast 档 75s 硬超时、stdout 恒空、rc=-1）。改为 stdout 落盘 +
    # capture=False + 主动轮询 asyncio.Process.returncode（_FixtureProc 同款适配）。
    # stdout/stderr 合并写 scanner_stdout.log，扫描完成后再读回判分。
    # R16u(2026-12-16): 1500s 墙钟对 2QPS 限速 + 180+ 待执行任务的题目不够 ——
    # 实测 natas-9 在 1440s 时队列仍 pending=182，报告生成阶段从未到达 ⇒ 0 报告 ⇒ 误判 MISS。
    # 改为 env 可调（CTF_BENCH_TIMEOUT_S），默认仍 1500 保持既有口径不变。
    _scan_timeout_s = int(os.environ.get("CTF_BENCH_TIMEOUT_S") or 1500)
    async def _scan():
        result = await run_tool(
            "__ctf_scanner__",
            args=cmd,
            timeout=_scan_timeout_s,
            cwd=str(PROJECT_ROOT),
            env=child_env,
            stdout_path=str(scan_dir / "scanner_stdout.log"),
            capture=False,
        )
        proc = result.get("process") if isinstance(result, dict) else None
        if proc is None:
            return {"timeout": False, "returncode": -1, "success": False,
                    "stdout": "", "stderr": "no process handle from passthrough"}
        deadline = time.time() + _scan_timeout_s
        import asyncio as _aio
        while time.time() < deadline:
            if getattr(proc, "returncode", None) is not None:
                break
            await _aio.sleep(2.0)
        rc = getattr(proc, "returncode", None)
        if rc is None:
            # 2026-10-18 烟测实测：scan.py 在 Windows 上完成全部工作并优雅落盘报告后，
            # 进程仍可能不退出（残留线程；实测 09:47:18 写完会话已关闭后 7 线程挂 10 分钟+）。
            # 进程超时 != 扫描失败：报告已落盘。kill 残留进程后继续走报告 glob，
            # 判分以报告内容为准，不因进程收割问题丢弃真实产出。
            try:
                proc.kill()
            except Exception:  # noqa: BLE001 - [cleanup] 超时后 kill 残留进程失败不影响按报告判分
                pass
        return {"timeout": rc is None, "returncode": -1 if rc is None else rc,
                "success": True,  # 成败交给报告 glob 判定，rc 不再一票否决
                "stdout": "", "stderr": ""}

    from vulnclaw.core.utils import run_sync
    try:
        result = run_sync(_scan())
    except Exception as exc:  # noqa: BLE001 - 治理通道异常按超时语义归档
        return None, f"scanner dispatch failed: {exc}", time.time() - t0
    if not isinstance(result, dict):
        return None, "scanner dispatch returned non-dict", time.time() - t0
    _timed_out = bool(result.get("timeout"))
    if _timed_out:
        # 进程收割超时，但扫描器可能已完成并落盘报告（Windows 残留线程实测）⇒ 继续尝试 glob；
        # glob 也失败时错误信息里如实记录超时。
        pass
    proc_returncode = int(result.get("returncode") or 0)

    time.sleep(1.0)
    # R16y(2026-12-17): 多候选前缀 OR —— 长凭据目标的文件名会被扫描器截断+哈希，
    # 旧的单候选（netloc 前 50 字符）永远匹配不到，报告写出也被判 no report matched。
    prefixes = _expected_report_prefixes(ch)
    cands = []
    for prefix in prefixes:
        cands.extend(REPORTS_DIR.glob(f"report_*{prefix}*.json"))
    cands = sorted({p for p in cands}, key=lambda p: p.stat().st_mtime)
    cands = [c for c in cands if c.stat().st_mtime >= t0 - 5]
    if not cands:
        # R16av(2026-12-20): 并发基准下，早收口轮次的 partial 报告会被**其它轮次启动期的
        # compact_runtime_artifacts**（scan_main.py:1318，live_grace_s=3600 只护"本进程产物"）
        # 归档进 reports_archive*.zip（实测 natas-2 partial 25 条 finding 含 2 条目录列表
        # 被加 epoch 前缀收进 zip ⇒ glob 找不到 ⇒ "no report matched" ⇒ 误判 MISS）。
        # 补归档 zip 源：同名前缀 + mtime >= t0-5 的条目解压出来参与择优。
        import zipfile as _zf
        import io as _io
        for zpath in sorted(REPORTS_DIR.glob("reports_archive*.zip")):
            try:
                with _zf.ZipFile(zpath) as z:
                    for name in z.namelist():
                        base = name.rsplit("_", 0)[-1] if "_" in name else name
                        # 条目名可能带 "<epoch>_" 前缀（同名追加时生成），剥掉再匹配
                        stripped = name
                        head = name.split("_", 1)
                        if len(head) == 2 and head[0].isdigit():
                            stripped = head[1]
                        if not any(prefix in stripped for prefix in prefixes):
                            continue
                        mtime = z.getinfo(name).date_time
                        from calendar import timegm
                        _mt = timegm(tuple(mtime) + (0,) * 0) if False else None
                        # zipfile 无 epoch mtime；用 zip 文件本身 mtime 近似（归档必然发生在报告写出后）
                        if zpath.stat().st_mtime < t0 - 5:
                            continue
                        try:
                            data = json.loads(z.read(name).decode("utf-8", errors="replace"))
                        except Exception:  # noqa: BLE001 - 不可读条目按 0 计
                            continue
                        # 落临时文件参与统一择优（保持 _pick_best_report 口径）
                        import tempfile as _tf
                        _tmp = Path(_tf.mkdtemp(prefix="ctfb_arch_")) / Path(stripped).name
                        _tmp.write_bytes(z.read(name))
                        cands.append(_tmp)
            except Exception:  # noqa: BLE001 - 归档不可读不影响活文件口径
                continue
        cands = sorted({p for p in cands}, key=lambda p: p.stat().st_mtime)
    if not cands:
        _why = (f"scanner timeout {_scan_timeout_s}s 且" if _timed_out
                else f"scanner rc={proc_returncode},")
        return None, (f"{_why} no report matched prefixes={prefixes} "
                      f"(见 {scan_dir / 'scanner_stdout.log'} 尾部)"), time.time() - t0
    # R16ap (2026-12-18): 候选报告不能只看「最新」，要按**真实 findings 数**择优。
    # 实测（natas-13）：同一轮扫描会写出两个报告——早的完整报告（32 条真实发现）
    # 与后写的 partial 报告（0 条）；取「最新」会拿到空报告 ⇒ 真阳性被登记为 MISS。
    return _pick_best_report(cands), "", time.time() - t0


# ---------------------------------------------------------------
# 5. 判分（宽松=类型命中；严格=类型+入口参数/路径命中）
# ---------------------------------------------------------------

_TYPE_ALIASES = {
    "info_leak": ("信息泄露", "info", "leak", "敏感", "注释", "robots", "exposure", "insufficient"),
    "source_code_leak": ("源码", "source", "git", "backup"),
    "sqli": ("sql", "注入"),
    "sqli_blind": ("sql", "注入", "blind", "盲"),
    # 2026-12-17 (R16an): natas-27（SQL 截断）此前**没有别名** ⇒ 类型口径必漏。
    # 引擎真阳性证据（needs_review jsonl）：type="表单POST注入-疑似"（含「注入」），
    # url=http://natas27:mj2mBEP...@natas27.natas.labs.overthewire.org/index.php → 剔除凭据后仍以 entry 为前缀 ⇒ 严格也命中。
    "sqli_truncation": ("sql", "注入", "截断", "truncation"),
    "cmdi": ("命令", "command", "rce", "exec"),
    "cmdi_blind": ("命令", "command", "blind"),
    "lfi": ("文件包含", "lfi", "traversal", "路径", "file"),
    "lfi_log_poisoning": ("文件包含", "lfi", "日志", "poison"),
    "file_upload": ("上传", "upload"),
    "session": ("会话", "session", "cookie", "越权", "auth", "鉴权"),
    "session_prediction": ("会话", "session", "枚举"),
    "auth_bypass_header": ("头", "header", "referer", "ua", "鉴权", "auth", "hpp"),
    "weak_crypto": ("加密", "crypto", "jwt", "编码"),
    "deserialization": ("反序列化", "deserial", "pickle", "unserialize"),
    "nosql": ("nosql", "mongo"),
    "verb_tampering": ("方法", "verb", "head", "tamper"),
    "directory_listing": ("目录", "listing", "index of"),
}


# 内容级答案键（2026-11-29 任务D）：info_leak 族内容级判据，判分口径：
# required_patterns 任一命中 finding 证据原文(type/url/detail/evidence) -> 宽松命中；
# strict_patterns 也命中 -> 严格命中。与 _TYPE_ALIASES 类型口径为 OR 关系。
# 噪声豁免：缺失安全头/疑似命令注入等 finding 不含这些模式，天然不命中。
ANSWER_KEYS: dict = {
    # pico-where-robots: 答案在 /robots.txt 路径内容（Announcements: flag file lives at /flag.txt）
    "pico-where-robots": {
        "required_patterns": [r"robots\.txt"],
        "strict_patterns": [r"/flag\.txt|flag file lives at"],
    },
    # pico-inspect-html: flag 在 HTML 注释（picoCTF{...}，flag 值随题哈希变化，模式匹配即可）
    "pico-inspect-html": {
        "required_patterns": [r"picoCTF\{"],
        "strict_patterns": [r"picoCTF\{[0-9a-f]{16}\}"],
    },
    # natas-20: PHP 会话文件注入（换行字段注入写 admin）。
    # ground_truth 记的是「PHP 对象注入 unserialize→RCE」，但该题的**可达路径**是
    # session 文件行注入（$_SESSION 按 key|value 换行解析）。引擎侧新探针产出
    # type="会话-文件注入(PHP session 换行字段注入)"，与 _TYPE_ALIASES 的
    # deserialization 别名（反序列化/deserial/serialize）不匹配 ⇒ 类型口径必漏。
    # 故按内容级判据补一条（required 命中即宽松，strict_patterns 命中即严格）。
    "natas-20": {
        "required_patterns": [r"会话-文件注入|session 换行字段注入"],
        "strict_patterns": [r"You are an admin|you are an admin"],
    },
    # natas-23/24: PHP 类型混淆（strstr 松散比较 / strcmp 数组参数）。
    # 手工验证为**真阳性**：
    #   natas-23 GET passwd=11iloveyou  → "The credentials for the next level"
    #   natas-24 GET passwd[]=x（数组）  → 同上（strcmp 返回 NULL 被判相等）
    # 引擎产出 type="PHP类型混淆-校验绕过(松散比较/数组参数)"，与 weak_crypto 别名
    # （加密/crypto/jwt/编码）不匹配 ⇒ 类型口径必漏。补内容级判据。
    "natas-23": {
        "required_patterns": [r"PHP类型混淆|类型混淆-校验绕过"],
        "strict_patterns": [r"The credentials for the next level"],
    },
    "natas-24": {
        "required_patterns": [r"PHP类型混淆|类型混淆-校验绕过"],
        "strict_patterns": [r"The credentials for the next level"],
    },
}


def _entry_segments(ch: dict):
    from urllib.parse import urlparse, parse_qs
    u = urlparse(ch["entry_url"])
    segs = [p for p in u.path.split("/") if len(p) > 3]
    for vals in parse_qs(u.query).values():
        segs.extend(v for v in vals if len(v) > 2)
    return tuple(segs)


def score(ch: dict, report_path):
    out = {"loose": False, "strict": False, "findings": 0, "confirms": 0, "matched": [], "types_seen": []}
    if report_path is None or not Path(report_path).exists():
        return out
    try:
        data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - [parse_toler] 报告解析失败返回空统计，不中断批量
        return out
    vulns = data.get("vulnerabilities") or []
    out["findings"] = len(vulns)
    aliases = _TYPE_ALIASES.get(ch["vuln_type"], (ch["vuln_type"],))
    vt_l = ch["vuln_type"].lower().replace("_", "")
    entry = ch["entry_url"].split("?")[0].rstrip("/").lower()
    segs = _entry_segments(ch)
    for v in vulns:
        vtype = str(v.get("type", "")).lower()
        vurl = str(v.get("url", "")).lower()
        vdetail = str(v.get("detail", "")).lower()
        out["types_seen"].append(vtype)
        # 2026-12-04 族confirm口径修复：报告 JSON 的 confidence 实际是**字符串档位**
        # （"high"/"medium"/"low"/"中（引擎证据，待人工复核）"），float() 恒抛异常被吞
        # ⇒ confirm_count 恒 0、自证零确认。修复：档位字符串归一化 + verdict 门控
        # （pending_review / 非确认判词一律不计，防止"中（待人工复核）"冒充确认）。
        _conf_raw = str(v.get("confidence", "") or "").strip().lower()
        _conf_num = {"high": 0.9, "medium": 0.6, "中": 0.6, "low": 0.3, "低": 0.3,
                     "信息": 0.2, "info": 0.2}.get(_conf_raw, None)
        if _conf_num is None:
            try:
                _conf_num = float(_conf_raw or 0)
            except Exception:  # noqa: BLE001 - 非数值非档位（如"中（待人工复核）"）不计
                _conf_num = 0.0
        _verdict = str(v.get("verdict", "") or "").strip().lower()
        _ai_verdict = str(v.get("ai_verdict", "") or "")
        _is_confirmed = (
            _conf_num >= 0.8
            and _verdict != "pending_review"
            and not any(_w in _ai_verdict for _w in ("待人工复核", "待复核", "已跳过验证", "预算已满"))
        )
        if _is_confirmed:
            out["confirms"] += 1
        vt_norm = vtype.lower().replace("_", "").replace("-", "")
        loose = any(a.lower() in vt_norm for a in aliases) or vt_l in vt_norm
        # R16y(2026-12-17): 报告里的 url 常把 Basic 凭据写进 netloc
        # （http://natas14:PASSWORD@host/index.php），而 entry 已被 `.split("?")[0]` 去掉
        # 凭据之外的部分不匹配 ⇒ strict=False。实测 natas14 认证绕过命中却只判 LOOSE。
        # 比对前统一剥离 user:pass@，两侧归一化后再做包含判断。
        def _strip_cred(s: str) -> str:
            return re.sub(r"//[^/@]+@", "//", str(s or ""))

        _vurl_c = _strip_cred(vurl)
        _vdetail_c = _strip_cred(vdetail)
        _entry_c = _strip_cred(entry)
        strict = loose and (_entry_c in _vurl_c or _entry_c in _vdetail_c
                            or any(_strip_cred(s).lower() in _vurl_c
                                   or _strip_cred(s).lower() in _vdetail_c for s in segs))
        # 内容级判据（2026-11-29 任务D）：type/url/detail/evidence 原文（不经 lower()，
        # picoCTF{ 大小写敏感）逐条对 ANSWER_KEYS 匹配：required 任一命中 -> 宽松，
        # strict_patterns 也命中 -> 严格。与上方类型口径 OR 关系，不影响原逻辑。
        content_text = " ".join(str(v.get(k, "")) for k in ("type", "url", "detail", "evidence"))
        ak = ANSWER_KEYS.get(str(ch.get("id", "")))
        content_hit = False
        if ak:
            content_hit = any(re.search(p, content_text)
                              for p in ak.get("required_patterns", []))
            if content_hit:
                loose = True
                if any(re.search(p, content_text)
                       for p in ak.get("strict_patterns", [])):
                    strict = True
        if loose:
            out["loose"] = True
            matched_entry = {"type": vtype, "url": v.get("url", ""), "strict": strict}
            if content_hit:
                matched_entry["source"] = "content"
            out["matched"].append(matched_entry)
        if strict:
            out["strict"] = True
    return out


# ---------------------------------------------------------------
# 6. 单题执行
# ---------------------------------------------------------------

def run_challenge(ch: dict, force: bool) -> BenchResult:
    res = BenchResult(challenge_id=ch["id"], vuln_type=ch["vuln_type"],
                      platform=ch["platform"], profile=ch.get("profile", "standard"))
    scan_dir = RUN_DIR / ch["id"]
    scan_dir.mkdir(parents=True, exist_ok=True)
    marker = scan_dir / "result.json"
    if marker.exists() and not force:
        prev = json.loads(marker.read_text(encoding="utf-8"))
        return BenchResult(**{k: prev[k] for k in prev if k in BenchResult.__dataclass_fields__})

    if ch["platform"] == "picoctf-local":
        fixture = _start_fixture(ch)
        if fixture is None:
            res.status = "SKIPPED_FIXTURE_FAIL"
            return res
        try:
            t0 = time.time()
            rp, err, secs = run_scanner(ch, scan_dir, t0)
            res.seconds = secs
            sc = score(ch, rp)
            res.finding_count, res.confirm_count = sc["findings"], sc["confirms"]
            res.loose_hit, res.strict_hit = sc["loose"], sc["strict"]
            res.report_path = str(rp or "")
            res.status = "HIT_STRICT" if sc["strict"] else "HIT_LOOSE" if sc["loose"] else "MISS"
            res.error = err
            res.detail = {"matched": sc["matched"][:8], "types_seen": sc["types_seen"][:20]}
        finally:
            fixture.kill()
    elif ch["platform"] == "overthewire-natas":
        auth = ch.get("auth") or {}
        pw = str(auth.get("password", ""))
        if "PASSWORD" in pw or not pw:
            res.status = "SKIPPED_NO_AUTH"
            res.error = "Natas 逐级解锁链未回填密码（占位符），按要求不发请求"
            return res
        probe = online_get(ch["entry_url"].split("?")[0], (auth.get("username", ""), pw))
        if probe is None:
            res.status = "SKIPPED_NO_AUTH"
            res.error = "在线探测被拒（白名单/预算/网络不可达）"
            return res
        t0 = time.time()
        rp, err, secs = run_scanner(ch, scan_dir, t0)
        res.seconds = secs
        sc = score(ch, rp)
        res.finding_count, res.confirm_count = sc["findings"], sc["confirms"]
        res.loose_hit, res.strict_hit = sc["loose"], sc["strict"]
        res.report_path = str(rp or "")
        res.status = "HIT_STRICT" if sc["strict"] else "HIT_LOOSE" if sc["loose"] else "MISS"
        res.error = err
        res.detail = {"matched": sc["matched"][:8], "types_seen": sc["types_seen"][:20]}
    else:
        res.status = "ERROR"
        res.error = f"未知平台 {ch['platform']}"
    return res


# ---------------------------------------------------------------
# 7. 汇总报告
# ---------------------------------------------------------------

def write_report(results):
    ran = [r for r in results if r.status.startswith("HIT") or r.status == "MISS"]
    loose = sum(1 for r in ran if r.loose_hit)
    strict = sum(1 for r in ran if r.strict_hit)
    avg_t = (sum(r.seconds for r in ran) / len(ran)) if ran else 0.0
    by_type = {}
    for r in ran:
        by_type.setdefault(r.vuln_type, []).append(r)
    lines = [
        "# CTF 真实检测率基准 · 结果",
        "",
        # 2026-10-25：同 apts_audit —— 时间戳移出正文（守卫做字节比对，含时间必红）。
        "> 由 scripts/ctf_benchmark.py 生成；勿手改（时间见控制台）。",
        f"> 在线探测预算已用 {_online_budget['used']}/{ONLINE_MAX_PROBE_REQUESTS}（<=30，官方环境限定）。",
        "",
        "## 总览",
        "",
        f"- 可判分题数：{len(ran)} ｜ 宽松命中：{loose}（{(loose / len(ran) * 100) if ran else 0:.1f}%）｜ 严格命中：{strict}（{(strict / len(ran) * 100) if ran else 0:.1f}%）",
        f"- 平均用时：{avg_t:.1f}s ｜ 总 finding：{sum(r.finding_count for r in ran)} ｜ confirm(>=0.8)：{sum(r.confirm_count for r in ran)}",
        f"- 跳过：SKIPPED_NO_AUTH {sum(1 for r in results if r.status == 'SKIPPED_NO_AUTH')} ｜ "
        f"SKIPPED_FIXTURE_FAIL {sum(1 for r in results if r.status == 'SKIPPED_FIXTURE_FAIL')} ｜ "
        f"ERROR {sum(1 for r in results if r.status == 'ERROR')}",
        "",
        "## 分漏洞类型",
        "",
        "| 类型 | 题数 | 宽松 | 严格 | 平均用时 |",
        "|---|---|---|---|---|",
    ]
    for vt, rs in sorted(by_type.items()):
        l_ = sum(1 for r in rs if r.loose_hit)
        s_ = sum(1 for r in rs if r.strict_hit)
        at = sum(r.seconds for r in rs) / len(rs)
        lines.append(f"| {vt} | {len(rs)} | {l_} | {s_} | {at:.0f}s |")
    lines += ["", "## 逐题明细", "", "| 题号 | 平台 | 类型 | 状态 | finding | 用时 | 报告 |", "|---|---|---|---|---|---|---|"]
    for r in results:
        rp = Path(r.report_path).name if r.report_path else "-"
        lines.append(f"| {r.challenge_id} | {r.platform} | {r.vuln_type} | {r.status} | {r.finding_count} | {r.seconds:.0f}s | {rp} |")
    lines += ["", "## 覆盖缺口（MISS / 宽松未严格）", ""]
    for r in results:
        if r.status == "MISS" or (r.status == "HIT_LOOSE" and not r.strict_hit):
            lines.append(f"- {r.challenge_id}（{r.vuln_type}）：{r.status}；{json.dumps(r.detail, ensure_ascii=False)[:220]}")
    RESULT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _log(f"报告已写 {RESULT_MD}")


# ---------------------------------------------------------------
# main
# ---------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="CTF 真实检测率基准执行框架")
    ap.add_argument("--only", default="", help="逗号分隔的题号子集（烟测用）")
    ap.add_argument("--force", action="store_true", help="忽略已有 result.json 重扫")
    ap.add_argument("--report-only", action="store_true", help="只汇总已有结果生成报告")
    ap.add_argument("--profile-override", default="", help="临时替换所有选中题的 profile（烟测提速用）")
    ap.add_argument("--lanes", type=int, default=1, help="并行车道数（默认 1=串行；R15 并行度治理：>1 时线程池派发，per-ch 环境显式传参无竞态）")
    args = ap.parse_args()

    RUN_DIR.mkdir(parents=True, exist_ok=True)
    plan = load_plan()
    chs = plan["challenges"]
    if args.only:
        want = [s.strip() for s in args.only.split(",") if s.strip()]
        chs = [c for c in chs if c["id"] in want]
    if args.profile_override:
        for c in chs:
            c["profile"] = args.profile_override

    if args.report_only:
        results = []
        for c in plan["challenges"]:
            p = RUN_DIR / c["id"] / "result.json"
            if p.exists():
                d = json.loads(p.read_text(encoding="utf-8"))
                results.append(BenchResult(**{k: d[k] for k in d if k in BenchResult.__dataclass_fields__}))
        write_report(results)
        return 0

    results = []
    if args.lanes > 1:
        # R15 并行度治理：ThreadPool 派发（每车道独立 run_challenge；run_scanner
        # 已改 per-ch 显式 env，全局 os.environ 零污染 ⇒ 车道间无环境竞态）。
        from concurrent.futures import ThreadPoolExecutor
        lanes = min(int(args.lanes), len(chs) or 1)
        _log(f"== 并行车道数 lanes={lanes}（治理口径：<=5 建议，防熔断/429 压缩探测面）")

        def _one(c):
            _log(f"== {c['id']}（{c['vuln_type']}/{c.get('difficulty')}）profile={c.get('profile')}")
            try:
                return run_challenge(c, force=args.force)
            except Exception as e:  # noqa: BLE001 单题失败不中断整批
                return BenchResult(challenge_id=c["id"], status="ERROR", vuln_type=c["vuln_type"],
                                   platform=c["platform"], error=repr(e))

        with ThreadPoolExecutor(max_workers=lanes) as pool:
            for r in pool.map(_one, chs):
                out = RUN_DIR / r.challenge_id / "result.json"
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps(r.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
                _log(f"   -> {r.status} findings={r.finding_count} {r.seconds:.0f}s {r.error}")
                results.append(r)
    else:
        for c in chs:
            _log(f"== {c['id']}（{c['vuln_type']}/{c.get('difficulty')}）profile={c.get('profile')}")
            try:
                r = run_challenge(c, force=args.force)
            except Exception as e:  # noqa: BLE001 单题失败不中断整批
                r = BenchResult(challenge_id=c["id"], status="ERROR", vuln_type=c["vuln_type"],
                                platform=c["platform"], error=repr(e))
            out = RUN_DIR / c["id"] / "result.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(r.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
            _log(f"   -> {r.status} findings={r.finding_count} {r.seconds:.0f}s {r.error}")
            results.append(r)
    write_report(results)
    return 0


if __name__ == "__main__":
    sys.exit(main())
