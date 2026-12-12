# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/tool_registry.py
"""
统一工具注册表 - 基于 thirdparty/tools.yaml 配置
"""
import asyncio
import json
import re
import subprocess
import os
import shutil
import sys
import threading
import time
import yaml
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnclaw.config.settings import PROJECT_CACHE_DIR, settings
from vulnclaw.core.logger import logger
from vulnclaw.core.utils import get_tool_path, tool_env_fingerprint
from vulnclaw.paths import TOOLS_HOME

TOOLS_CONFIG_PATH = Path(settings.thirdparty_dir) / "tools.yaml"
TOOLS_AUTO_CONFIG_PATH = TOOLS_CONFIG_PATH.with_name("tools_auto.yaml")
THIRDPARTY_PATH = TOOLS_CONFIG_PATH.parent
CONFIG_TTL = 60
_CONFIG_CACHE: Dict[str, Any] = {}
_PATH_CACHE: Dict[str, Optional[str]] = {}
# Here we still hit the cached None directly ⇒ `tool_available` is always false. Must also invalidate at **this level** by fingerprint.
_PATH_CACHE_STAMP: Any = None
_CAPABILITY_CACHE: Dict[str, Dict[str, Any]] = {}

# A5.5: Tool failure alternative chain - when the main tool is missing/failing, append degradation path (informative, does not change success semantics)
_TOOL_FALLBACKS: Dict[str, str] = {
    "nuclei": "本地规则引擎（vulnclaw 30 检测引擎）",
    "ffuf": "本地目录枚举（engines 目录引擎）",
    "subfinder": "本地被动子域（crt.sh / DNS 查询）",
    "gau": "本地 URL 收集（Wayback CDX API 直连）",
    "naabu": "本地端口扫描（python-socket 探测）",
    "nmap": "本地端口扫描（python-socket 探测）",
    "katana": "本地爬虫（aiohttp 链接提取）",
    "dalfox": "本地 XSS 引擎（xss_echo 规则）",
}
# Tool call statistics (success/failure/demotion). Written by `record_tool_result` (full path of run_tool)
_TOOL_CALL_STATS: Dict[str, Dict[str, int]] = {}

# Why must merge: the previous grading table in this file, parameter blacklist, and tool name -> dangerous op alias table in danger_guard
try:  # pragma: no cover - Degraded to "all read" on import failure, never let the tool layer collapse during import
    from vulnclaw.core.danger_guard import tool_danger_level as _tool_danger_level
except Exception:  # noqa: BLE001
    def _tool_danger_level(_name: str) -> str:
        return "read"


_LEVEL_RANK = {"read": 0, "write": 1, "destructive": 2}


def grade_danger_op(op_name: str) -> str:
    """G5: 返回操作危险级别（read/write/destructive）。未知工具默认 read（不阻断扫描）。"""
    try:
        level = _tool_danger_level((op_name or "").lower())
    except Exception:  # noqa: BLE001 - Grading does not affect tool execution
        level = "read"
    if level not in _LEVEL_RANK:
        level = "read"
    return level


def _compliance_blocks_writes() -> bool:
    """合规模式当前是否为**硬上限**（True = 写级/破坏级动作一律拒绝）。

    🔴 2026-10-11 修一个真实缺口：本函数原先**只**读 settings，于是
    `DANGER_LEVEL_WRITE_ALLOW=1` 会在 `COMPLIANCE_MODE=true`（**默认值**）时
    **单方面绕过合规上限** —— 而 `DangerGuard.require_approval()` 明确把合规
    当作「无论 `--dangerous` / allow 清单都一律拒绝」的硬上限。
    ⇒ 两套判据口径不一致 = 合规上限可被绕过（方向是**更危险**，不是更安全）。

    为什么查 `guard` 而不查 `settings.compliance_mode`：
      - `settings.compliance_mode` 是**配置**（进程启动时的快照）；
      - `scan_main.py:984` 的 `--dangerous` + 双因子走的是
        `guard.set_compliance(False)` —— 只改**运行时实例**，**不回写 settings**。
      ⇒ 运行时真相只在 `guard.compliance` 上。查 settings 会漏掉这条路径。

    fail-closed：拿不到 `guard` 时按「合规在生效」处理（宁可拒绝）。
    """
    try:
        from vulnclaw.core.danger_guard import guard
        return bool(guard.compliance)
    except Exception:  # noqa: BLE001 - Failure to obtain runtime status: fail-closed
        return True


def is_danger_allowed(level: str) -> bool:
    """G5: 依据 settings **与运行时合规状态**判断该危险级别当前是否允许执行。

    ⚠️ 合规模式是**硬上限**，优先级高于任何分级开关（与
    `DangerGuard.require_approval()` 同口径）。`--dangerous` + 双因子通过
    `guard.set_compliance(False)` 退出合规后，写级动作才可能放行。
    """
    if level == "read":
        return True
    if level in ("write", "destructive"):
        if _compliance_blocks_writes():
            return False
        if settings.dangerous_mode == "allow":
            return True
        if level == "write":
            return bool(settings.danger_level_write_allow)
        return bool(settings.danger_level_destructive_allow)
    return True


def record_tool_result(name: str, success: bool, degraded: bool = False) -> None:
    """A5.5: 记录工具调用结果（成功/失败/降级）。"""
    stats = _TOOL_CALL_STATS.setdefault(name, {"success": 0, "failure": 0, "degraded": 0})
    stats["success" if success else "failure"] += 1
    if degraded:
        stats["degraded"] += 1


def get_tool_stats(name: str = None) -> Dict[str, Any]:
    """A5.5: 读取工具调用统计。"""
    if name:
        return dict(_TOOL_CALL_STATS.get(name, {}))
    return {k: dict(v) for k, v in _TOOL_CALL_STATS.items()}


def _attach_fallback(name: str, result: Dict[str, Any]) -> Dict[str, Any]:
    """A5.5: 失败结果附降级说明（信息性提示，不改变 success 语义）。"""
    fb = _TOOL_FALLBACKS.get(name)
    if fb:
        result["fallback"] = fb
        result["fallback_hint"] = f"{name} 不可用时降级为: {fb}"
    return result


# `_infer_usage_target()` must first remove their values, otherwise the proxy URL (like
#:
# Note: The token is already `.lower()` when looking up the table, so uppercase keys **must not** appear here
_NON_TARGET_VALUE_FLAGS = frozenset({
    "proxy", "http-proxy", "https-proxy", "socks", "socks5", "x",
    "w", "wordlist", "o", "output", "out", "oj", "ox", "on", "og",
    "t", "templates", "template", "l", "list", "targets", "target-file",
    "config", "c",
    "h", "header", "headers", "cookie", "user-agent", "ua",
})


def _infer_usage_target(args, kwargs) -> str:
    """为 `tool_usage.jsonl` 的 target 侧采集推断目标（2026-10-26 P3-1）。

    ## 为什么需要

    P3-1（按 target_class 分层冷启动先验）实测复核的结论是：
    **没有任何单一日志同时带「工具级 duration_ms + 目标标识」**。
    `tool_usage.jsonl` 是唯一有工具级耗时的源，却完全没有 target 侧字段 ⇒
    想分层时无从分组。数值不能编，但**采集可以现在就建起来**，让之后每次真实
    扫描自动累积——本函数就是那条采集链路的"尽力推断"部分。

    ## 判据（刻意保守：宁可留空，绝不猜）

    按顺序找第一个**明确像 URL 或 host:port** 的 token：
      1. 显式 `kwargs["target"]` / `kwargs["url"]`（调用方主动给，最可信）；
      2. 以 `http://` / `https://` 开头的 token；
      3. 形如 `host:port` 且 port 是纯数字的 token。
    其它一律返回空字符串 —— 例如 `-u`、`http`、裸域名（`example.com` 不带端口）
    都不认，因为裸域名可能是文件路径或参数值，猜错会制造假 identity。

    ## 2026-10-27 修：代理地址不得被当成 target（体检反馈 #3）

    实测原实现：`_infer_usage_target(['-proxy','http://127.0.0.1:1',…,
    'http://realtarget.test/'], {})` 返回 **`'http://127.0.0.1:1'`** ——
    上游代理地址进了 target_class 计数。代理 URL 长得和目标 URL 一模一样，
    所以"按形状找第一个"必然踩这个坑。

    修法：**先剔除"非目标 flag 的取值"**（`_NON_TARGET_VALUE_FLAGS`），再做形状判断。
    这批 flag 的取值都是**基础设施地址/文件路径**，不是被扫目标：
    `-proxy/--proxy/-x`（代理）、`-w`（字典）、`-o`（输出）、`-t/-templates`
    （模板目录）、`-l`（目标列表文件）、`-H/--header`（头）、`--config`。
    同时支持 `--proxy=http://…` 这种内联写法。

    刻意**不**做成"猜哪个更像真目标"：那需要语义判断，猜错就制造假 identity。
    宁可返回空串（空会被报表判 insufficient），也不返回一个可能错的 host。

    ## 为什么不用"第一个非 flag 参数"

    很多工具的命令行形如 `nuclei -u http://x -t /path`，第一个非 flag token
    是 `http://x` 没错；但 `sqlmap -u http://x --batch` 里 `--batch` 之后可能
    还有别的 URL，而 `ffuf -w wordlist.txt -u http://x/FUZZ` 的**第一个非 flag
    token 是 wordlist 文件路径**。用"第一个非 flag"会把 wordlist 当 target，
    那正是本项目反复出现的「声明≠现实」。
    """
    try:
        for key in ("target", "url", "target_url"):
            v = kwargs.get(key)
            if isinstance(v, str) and v.strip():
                return v.strip()
    except Exception:  # noqa: BLE001
        pass

    tokens = []
    try:
        if args:
            tokens.extend(str(a) for a in args if a is not None)
        if kwargs.get("extra_args"):
            tokens.extend(str(a) for a in kwargs["extra_args"] if a is not None)
    except Exception:  # noqa: BLE001
        return ""

    candidates: list = []
    _skip_next = False
    for tok in tokens:
        s = str(tok).strip()
        if _skip_next:
            _skip_next = False
            continue
        low = s.lower()
        if low.startswith("-"):
            if "=" in s:
                flag_part, _, val_part = s.partition("=")
                if flag_part.lstrip("-").lower() in _NON_TARGET_VALUE_FLAGS:
                    continue
            if low.lstrip("-").split("=", 1)[0] in _NON_TARGET_VALUE_FLAGS:
                _skip_next = True
            continue
        candidates.append(s)

    for s in candidates:
        low = s.lower()
        if low.startswith("http://") or low.startswith("https://"):
            return s
    for s in candidates:
        # host:port - host part must not be empty, port must be all digits, and **must not** be a Windows path.
        #
        if ":" in s and "\\" not in s and "\x00" not in s:
            head, _, tail = s.rpartition(":")
            if head and tail.isdigit() and ":" not in head:
                return s
    return ""


def _finalize_failure(name: str, error: str, returncode: int = -1, cmd: str = "") -> Dict[str, Any]:
    """A5.5: 统一构造失败结果：记录统计 + 附降级说明。

    2026-10-26（体检报告 P1 收口）：这里同时挂上 **outcome 三态** 与
    **evidence_source 归属**。此前这两个字段只接在 `_raw_command` /
    `_run_passthrough` 兜底分支上，生产主路径（sandbox_run ⇒ _finalize_failure /
    成功构造点）从不产出 ⇒ P0-3「失败即失败」与 P0-5「证据来源」在真实工具调用上
    **从不生效**（体检报告实测 run_tool keys 无此二字段）。
    """
    record_tool_result(name, False)
    result = {"success": False, "error": error, "returncode": returncode, "cmd": cmd}
    # Tri-state: the failure path must be failed (timeout/exception without output, not "ran clean").
    try:
        result["outcome"] = classify_tool_outcome(returncode, "", "", name)
    except Exception:  # noqa: BLE001 - Categorization failure must not affect the failure semantics itself
        result["outcome"] = _TOOL_OUTCOME_FAILED
    # Evidence source: The failing tool call does not produce new evidence for the target **at all**, but it is still the output channel of the tool
    try:
        result["evidence_source"] = classify_evidence_source(name)
    except Exception:  # noqa: BLE001
        result["evidence_source"] = _EVIDENCE_SOURCE_FALLBACK
    return _attach_fallback(name, result)


def _read_yaml(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as exc:
        logger.warning(f"⚠️ 加载工具配置失败 {path.name}: {exc}")
        return {}


def _write_auto_config(tools: Dict[str, Any]) -> None:
    try:
        with open(TOOLS_AUTO_CONFIG_PATH, "w", encoding="utf-8") as f:
            yaml.safe_dump({"tools": tools}, f, allow_unicode=True, sort_keys=True)
    except OSError as exc:
        logger.warning(f"⚠️ 写入自动工具配置失败: {exc}")


def _executable_candidates(path: Path) -> bool:
    if not path.is_file():
        return False
    if os.name == "nt":
        return path.suffix.lower() in {".exe", ".bat", ".cmd", ".com"}
    return path.suffix == "" and os.access(path, os.X_OK)


_AUTO_DISCOVERY_MAX_DEPTH = 2

_AUTO_DISCOVERY_EXCLUDE_PREFIXES = ()


def _auto_discovery_included(executable: Path) -> bool:
    """该可执行文件是否应被自动登记为受管工具。

    只接受 thirdparty/<tool>.exe 与 thirdparty/<dir>/<tool>.exe 两种布局。更深的层
    属于"第三方工具自带的内部二进制"，它们不是扫描工具：
      • <tool>/jre/bin/{java,javac,jdb,keytool,...}.exe（第三方工具自带的 JRE）
      • OneForAll/thirdparty/massdns/…/massdns.exe（OneForAll 自带子依赖）
    实测这些会被 rglob 抓进 tools_auto.yaml，把 Agent 的工具清单冲成噪音
    （曾出现 java/javac/jdb/keytool/klist/ktab/rmiregistry 等伪工具）。
    """
    if not _executable_candidates(executable):
        return False
    try:
        rel_parts = executable.relative_to(THIRDPARTY_PATH).parts
    except ValueError:
        return False
    if len(rel_parts) > _AUTO_DISCOVERY_MAX_DEPTH:
        return False
    return not rel_parts[0].startswith(_AUTO_DISCOVERY_EXCLUDE_PREFIXES)


def discover_auto_tools() -> Dict[str, Any]:
    """扫描 thirdparty 并合并新增/变动的可执行文件，不覆盖 tools.yaml 条目。

    登记范围见 _auto_discovery_included；同时剪除历史遗留的噪音条目
    （第三方内部二进制）与二进制已不存在的失效条目。
    """
    auto_data = _read_yaml(TOOLS_AUTO_CONFIG_PATH)
    auto_tools = auto_data.get("tools", {})
    configured = _read_yaml(TOOLS_CONFIG_PATH).get("tools", {})
    changed = False

    # Pruning 1: Historical legacy out-of-bounds entries (noise from old version rglob without depth limit writing JRE/sub-dependencies)
    for stale in list(auto_tools.keys()):
        recorded = str((auto_tools.get(stale) or {}).get("executable") or "")
        if not recorded or not _auto_discovery_included(Path(recorded)):
            auto_tools.pop(stale, None)
            changed = True

    if THIRDPARTY_PATH.exists():
        for executable in THIRDPARTY_PATH.rglob("*"):
            if not _auto_discovery_included(executable):
                continue
            name = executable.stem
            if name in configured:
                continue
            fingerprint = f"{executable.stat().st_size}:{executable.stat().st_mtime_ns}"
            current = auto_tools.get(name, {})
            if current.get("executable") != str(executable) or current.get("fingerprint") != fingerprint:
                auto_tools[name] = {
                    "executable": str(executable),
                    "default_args": "",
                    "timeout": 60,
                    "output_format": "text",
                    "output_file": False,
                    "fingerprint": fingerprint,
                }
                changed = True

    if changed or not TOOLS_AUTO_CONFIG_PATH.exists():
        _write_auto_config(auto_tools)
    return auto_tools


#
#
_AUTO_DISCOVERY_DONE = False


def _ensure_auto_discovery() -> None:
    """惰性执行一次 thirdparty/ 自动发现（见上方说明）。"""
    global _AUTO_DISCOVERY_DONE
    if _AUTO_DISCOVERY_DONE:
        return
    _AUTO_DISCOVERY_DONE = True
    try:
        discover_auto_tools()
    except Exception:  # noqa: BLE001 - Any exception must not affect the main process when discovery is an enhancement item
        logger.warning("⚠️ [Tool] 自动发现执行失败（已忽略，不影响工具执行）")


def _load_config_file(path: Path) -> Dict[str, Any]:
    key = str(path)
    now = time.monotonic()
    cached = _CONFIG_CACHE.get(key)
    if cached and now - cached["time"] < CONFIG_TTL:
        return cached["data"]
    if path == TOOLS_AUTO_CONFIG_PATH:
        _ensure_auto_discovery()
    data = _read_yaml(path).get("tools", {})
    _CONFIG_CACHE[key] = {"time": now, "data": data}
    return data


def load_tool_config(name: str) -> Optional[Dict[str, Any]]:
    """优先从 tools.yaml 读取，未找到时读取 tools_auto.yaml。"""
    if is_tool_denied(name):
        return None
    config = _load_config_file(TOOLS_CONFIG_PATH).get(name)
    if config is not None:
        return config
    return _load_config_file(TOOLS_AUTO_CONFIG_PATH).get(name)


def is_tool_denied(name: str) -> bool:
    """工具是否被 `TOOL_DENYLIST` 显式禁用（逗号分隔、大小写不敏感）。

    2026-09-19 新增：给"在本环境不可达/零收益的外置工具"一个统一关闭入口，
    避免每轮白等（如 interactsh-client 每次 8s 超时）与残留子进程。
    收口点：`resolve_tool_path` / `load_tool_config`，因此 `tool_available` 与
    `run_tool` 的判定口径自动一致（不会出现"可用却跑不了"）。
    """
    try:
        _raw = str(settings.tool_denylist or "")
    except Exception:  # noqa: BLE001 - Configuration exceptions are treated as not disabled (maintain old behavior)
        return False
    if not _raw.strip():
        return False
    return str(name or "").strip().lower() in {
        s.strip().lower() for s in _raw.split(",") if s.strip()
    }


def reap_orphan_tools() -> int:
    """清理"父进程已消失"的工具残留进程；扫描启动时调用一次。

    见 docs/records/incidents/2026-09-19-orphan-tool-processes.md —— 背景：工具超时/取消路径
    的泄漏已由 `_kill_process_tree` 堵住，但**扫描进程被强杀**（任务管理器 / 外部 Terminate /
    崩溃）时 Python 的 finally 根本不执行 ⇒ 子工具成为孤儿继续跑（实测残留 katana/nuclei
    等）。本函数做启动期兜底清理。

    匹配判据（二次修正）：**按"本项目已声明工具的可执行文件名"匹配**，而不是"exe 路径在
    thirdparty/ 下"——后者会漏掉装在别处的工具（实测 katana 实际位于
    `C:\\Users\\<u>\\go\\bin\\katana.exe`，不在 thirdparty，导致首版清理返回 0 个）。
    安全边界（绝不误杀）：
      - 只处理**已声明工具**的进程名（`tools.yaml` / `tools_auto.yaml` 的工具名及其解析出的 exe 名），
        系统进程、其它程序一律不碰；
      - 只处理**父进程不存在**的进程——父进程仍活着说明归属某个正在跑的扫描，跳过。
    任何异常静默（清理是增强项，绝不影响扫描启动）。
    """

    try:
        import psutil
    except ImportError:
        return 0
    names: set = set()
    try:
        _cfgs: Dict[str, Any] = {}
        _cfgs.update(_load_config_file(TOOLS_CONFIG_PATH) or {})
        _cfgs.update(_load_config_file(TOOLS_AUTO_CONFIG_PATH) or {})
        for _n in _cfgs:
            _low = str(_n).lower()
            names.add(_low)
            names.add(f"{_low}.exe")
            try:
                _p = resolve_tool_path(_n)
                if _p:
                    names.add(os.path.basename(str(_p)).lower())
            except Exception:  # noqa: BLE001 - Individual tool parsing failure does not affect others
                continue
    except Exception:  # noqa: BLE001
        return 0
    if not names:
        return 0
    killed = 0
    try:
        for _p in psutil.process_iter(["pid", "name", "ppid"]):
            try:
                _nm = str(_p.info.get("name") or "").lower()
                if not _nm or _nm not in names:
                    continue
                _ppid = int(_p.info.get("ppid") or 0)
                if _ppid and psutil.pid_exists(_ppid):
                    continue
                _p.kill()
                killed += 1
            except Exception:  # noqa: BLE001 - Continue with a single process failure
                continue
    except Exception:  # noqa: BLE001
        return killed
    if killed:
        logger.warning(f"🧹 [ToolReap] 启动清理：已终止 {killed} 个父进程已消失的残留工具进程")
    return killed


_JOB_HANDLE = None


class _ChildJobHandle:
    """一个子进程 Job Object 的句柄包装（Windows 专用）。

    职责边界（刻意做窄）：
      * `assign(pid)`：把指定 pid 放进本组。**必须在子进程存活期间调用**。
      * `close()`：关闭句柄 ⇒ 组内成员（含 reparent 后的孙进程）全部被杀。
      * `detach()`：放弃该组但**不杀组内进程**（工具正常结束时用 —— 工具自己
        spawn 的常驻孙进程不该被连带杀掉）。
    """

    def __init__(self, handle: Any, k32: Any):
        self._handle = handle
        self._k32 = k32
        self._closed = False

    def assign(self, pid: int) -> bool:
        """把 pid 加入本组；失败返回 False（调用方静默降级）。"""
        if self._closed or not pid:
            return False
        try:
            import ctypes

            k32 = self._k32
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.OpenProcess.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_uint]
            k32.AssignProcessToJobObject.restype = ctypes.c_int
            k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            h = k32.OpenProcess(0x1F0FFF, False, int(pid))  # PROCESS_ALL_ACCESS
            if not h:
                return False
            try:
                return bool(k32.AssignProcessToJobObject(self._handle, h))
            finally:
                k32.CloseHandle(h)
        except Exception as exc:  # noqa: BLE001 - Grouping failure does not affect tool execution
            logger.debug(f"[JobObject] 子进程入组失败（退回进程树清理）: {exc}")
            return False

    def close(self) -> None:
        """关闭句柄 ⇒ **杀掉整组**（含 reparent 后的孤儿孙进程）。"""
        if self._closed:
            return
        self._closed = True
        try:
            self._k32.CloseHandle(self._handle)
        except Exception:  # noqa: BLE001
            pass

    def detach(self) -> None:
        """放弃该组但**不杀组内进程**（正常收尾路径）。

        ⚠️ 必须**先清掉 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 再关句柄** ——
        该标志的语义是「最后一个句柄关闭时杀掉组内全部成员」。
        直接关句柄会把工具自己 spawn 的**该继续活着**的常驻进程一起杀掉。
        """
        if self._closed:
            return
        self._closed = True
        try:
            self._clear_kill_on_close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._k32.CloseHandle(self._handle)
        except Exception:  # noqa: BLE001
            pass

    def _clear_kill_on_close(self) -> None:
        """清掉 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 标志（组内进程得以存活）。"""
        import ctypes
        from ctypes import wintypes

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [("ReadOperationCount", ctypes.c_ulonglong),
                        ("WriteOperationCount", ctypes.c_ulonglong),
                        ("OtherOperationCount", ctypes.c_ulonglong),
                        ("ReadTransferCount", ctypes.c_ulonglong),
                        ("WriteTransferCount", ctypes.c_ulonglong),
                        ("OtherTransferCount", ctypes.c_ulonglong)]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class _EXT_LIMIT(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _BASIC_LIMIT),
                        ("IoInfo", _IO_COUNTERS),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        info = _EXT_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0
        self._k32.SetInformationJobObject(
            self._handle, 9, ctypes.byref(info), ctypes.sizeof(info)
        )


def _close_child_job(job: Optional["_ChildJobHandle"], kill: bool) -> None:
    """收尾子进程进程组。

    kill=True  → 关句柄（KILL_ON_CLOSE 生效）⇒ **整组被杀**（含 reparent 孤儿）；
    kill=False → 先清标志再关句柄 ⇒ 组内进程**存活**（正常结束路径）。

    永不 raise（收尾失败不得掩盖原始异常）。
    """
    if job is None:
        return
    try:
        if kill:
            job.close()
        else:
            job.detach()
    except Exception:  # noqa: BLE001
        pass


def _child_job_object() -> Optional["_ChildJobHandle"]:
    """为一个**子进程**创建独立的 kill-on-close Job Object（Windows 进程组边界）。

    2026-10-25 P0-2「取消传播 + 进程组回收」新增。为什么要"每个子进程一个 Job"：

    现状（`install_kill_on_exit_job`）只把**本进程**放进一个 Job。它能兜住
    "扫描进程被强杀"这一类整树消失的场景，但**兜不住单次工具取消**：

      * 取消只发生在某个工具子进程上，而那个子进程**早已退出**、
        它自己 spawn 的孙进程被**重新挂载**（reparent）到别的父进程
        ⇒ 那个孙进程**不在本进程的 Job 里**（Windows 的 Job 成员关系
        在创建时确定，不会因为父进程退出而转移）⇒ 取消后它继续在后台跑。
      * 实测（PROBE G）：假工具 spawn 一个 `sleep(3600)` 孙进程后立刻退出，
        取消 `_sandbox_local` 后该孙进程**仍然存活** ⇒ 孤儿泄漏。

    Windows 的 Job Object 是唯一能表达"进程组"语义的原语：
    `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`（0x2000）保证**句柄一关，组内全部成员被杀**，
    且成员关系**由创建时的父子关系继承**（子进程自动进组），reparent 无关。

    实测（PROBE H / PROBE I）：句柄关闭后 reparent 出来的孙进程**确实被杀干净**；
    且在"父进程已在别的 Job 里"的情况下嵌套入组**依然成功**（Windows 8+ 允许嵌套）。

    返回 Job 句柄（调用方负责 close/detach）；任何失败返回 None
    （绝不影响工具执行本身 —— 退回既有的 psutil 进程树清理）。
    """
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [("ReadOperationCount", ctypes.c_ulonglong),
                        ("WriteOperationCount", ctypes.c_ulonglong),
                        ("OtherOperationCount", ctypes.c_ulonglong),
                        ("ReadTransferCount", ctypes.c_ulonglong),
                        ("WriteTransferCount", ctypes.c_ulonglong),
                        ("OtherTransferCount", ctypes.c_ulonglong)]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class _EXT_LIMIT(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _BASIC_LIMIT),
                        ("IoInfo", _IO_COUNTERS),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.SetInformationJobObject.restype = ctypes.c_int
        k32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint,
        ]
        k32.CloseHandle.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]

        h_job = k32.CreateJobObjectW(None, None)
        if not h_job:
            return None
        info = _EXT_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(
            h_job, 9, ctypes.byref(info), ctypes.sizeof(info)  # 9 = ExtendedLimitInformation
        ):
            k32.CloseHandle(h_job)
            return None
        return _ChildJobHandle(h_job, k32)
    except Exception as exc:  # noqa: BLE001 - Group creation failure never affects tool execution
        logger.debug(f"[JobObject] 为子进程建组失败（退回进程树清理）: {exc}")
        return None


def _child_creation_flags() -> int:
    """子进程创建标志：Windows 上把工具放进**自己的进程组**。

    2026-10-25 P0-2 新增。为什么需要：

    既有 spawn 路径（`_sandbox_local` / `_run_passthrough`）在 Windows 上只传了
    `CREATE_NO_WINDOW`（只管"不弹黑框"），**没有**任何"进程组"边界。后果：

      * Ctrl+C（CTRL_C_EVENT）会被**广播给同一控制台的所有进程** —— 工具进程
        连同 Python 主进程一起收到，无法区分"是谁被取消"；
      * 想按组批量收尾（发 CTRL_BREAK / 杀整组）时**没有组可杀**。

    `CREATE_NEW_PROCESS_GROUP`（0x200）让子进程成为**新进程组的首进程**：
      * 它不再收到控制台的 Ctrl+C 广播（只收到显式发给该组的信号）；
      * 组内进程可被整体 terminate（配合 Job Object 一起构成进程组回收）。

    非 Windows 返回 0（POSIX 侧用 `start_new_session` 表达同义语义）。
    """
    if os.name != "nt":
        return 0
    try:
        return int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200))
    except Exception:  # noqa: BLE001
        return 0
def install_kill_on_exit_job() -> bool:
    """把当前进程放入"退出即杀光子进程"的 Windows Job Object（kill-on-close）。

    为什么（2026-09-19，用户要求"手动关闭 / 扫描完成时工具都必须能正常关闭"）：
    工具子进程只在"超时/取消"路径由 `_kill_process_tree` 清理；扫描进程被**强杀**
    （任务管理器 / 外部 Terminate / 崩溃）时 Python 的 finally 根本不会执行 ⇒ 子工具
    （katana/nuclei/ffuf…）变成孤儿继续跑（实测残留 20 个）。`reap_orphan_tools` 只是
    **下次启动**的兜底；`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 才是根治——进程一退出
    （含被强杀）即带走整棵子进程树。

    非 Windows / 任何失败一律静默返回 False，绝不影响扫描；重复调用幂等。
    """
    global _JOB_HANDLE
    if os.name != "nt":
        return False
    if _JOB_HANDLE is not None:
        return True
    try:
        import ctypes
        from ctypes import wintypes

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [("ReadOperationCount", ctypes.c_ulonglong),
                        ("WriteOperationCount", ctypes.c_ulonglong),
                        ("OtherOperationCount", ctypes.c_ulonglong),
                        ("ReadTransferCount", ctypes.c_ulonglong),
                        ("WriteTransferCount", ctypes.c_ulonglong),
                        ("OtherTransferCount", ctypes.c_ulonglong)]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class _EXT_LIMIT(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _BASIC_LIMIT),
                        ("IoInfo", _IO_COUNTERS),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.SetInformationJobObject.restype = ctypes.c_int
        k32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint,
        ]
        k32.AssignProcessToJobObject.restype = ctypes.c_int
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        h_job = k32.CreateJobObjectW(None, None)
        if not h_job:
            return False
        info = _EXT_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(
            h_job, 9, ctypes.byref(info), ctypes.sizeof(info)  # 9 = ExtendedLimitInformation
        ):
            return False
        if not k32.AssignProcessToJobObject(h_job, k32.GetCurrentProcess()):
            # Silent downgrade in another Job (old system does not allow nesting) → Bottom-up cleanup via reap/timeout
            return False
        _JOB_HANDLE = h_job
        logger.info(
            "🧷 [JobObject] 已启用 kill-on-close：本进程退出（含被强杀/手动结束任务）"
            "将自动带走全部工具子进程"
        )
        return True
    except Exception as exc:  # noqa: BLE001 - Failure is silent, never affects scanning
        logger.debug(f"[JobObject] 启用失败（忽略）: {exc}")
        return False


def resolve_tool_path(name: str) -> Optional[str]:
    """解析工具路径，并缓存结果。

    2026-09-19：顶部先判 `TOOL_DENYLIST`（is_tool_denied）——这是**单一收口点**，
    `tool_available` 与 `run_tool` 都经它，禁用后两者口径一致（不会"判定可用却跑不了"）。

    2026-10-14 平台化改造（扩展性）：缓存按 `tool_env_fingerprint()` 失效。
    此前 `_PATH_CACHE` **永久记住负结果**，进程运行期间往 `thirdparty/` 拷入新工具，
    `tool_available()` 会一直返回 False 直到重启 —— 这与「拷一个二进制 + 一条 YAML
    即可扩展」的平台目标直接冲突。
    """
    global _PATH_CACHE_STAMP
    _stamp = tool_env_fingerprint()
    if _stamp != _PATH_CACHE_STAMP:
        _PATH_CACHE.clear()
        _PATH_CACHE_STAMP = _stamp
    if is_tool_denied(name):
        logger.debug(f"🚫 [Tool] {name} 命中 TOOL_DENYLIST，按不可用处理")
        return None
    if name in _PATH_CACHE:
        return _PATH_CACHE[name]
    path = name if os.path.isabs(name) and os.path.isfile(name) else get_tool_path(name)
    if not path and os.path.isfile(str(THIRDPARTY_PATH / name)):
        path = str(THIRDPARTY_PATH / name)
    _PATH_CACHE[name] = path
    return path


def resolve_configured_tool(name: str, config: Optional[Dict[str, Any]]) -> Optional[str]:
    """按「配置 executable → 注册名」两段解析工具路径。

    配置里常写裸文件名（如 arjun 的 "arjun.exe"），而工具实际位于子目录
    （thirdparty/arjun/arjun.exe）。对裸文件名 get_tool_path 只查系统 PATH 与
    thirdparty 顶层，必然落空；按注册名解析才能命中 thirdparty/<name>/ 目录型分发。

    缺这层回退会让「治理目录已声明 + 二进制确实存在」的工具在 run_tool 处直接
    失败（arjun 曾因此报 "未找到工具: arjun"，使 param_discovery 能力全程空转）。
    """
    if not config:
        return resolve_tool_path(name)
    return resolve_tool_path(config.get("executable", name)) or resolve_tool_path(name)


def tool_available(name: str) -> bool:
    """工具是否可用（PATH 或 thirdparty，含目录型分发的内部可执行）。

    与 run_tool 的解析口径完全一致（run_tool → _run_tool_impl → resolve_tool_path），
    因此"tool_available 为真"等价于"run_tool 能找到这个工具"。

    **禁止用 shutil.which 做工具门禁**：thirdparty 下的工具（arjun / gitleaks /
    EHole / testssl.sh 等）不在系统 PATH，用 which 判定会让"已在治理目录声明、
    二进制也确实存在"的能力被静默跳过——run_arjun 曾因此永久早退，
    使 param_discovery 能力形同虚设。
    """
    try:
        return bool(resolve_tool_path(name))
    except Exception:  # noqa: BLE001 - Availability determination does not throw an error
        return False


def _build_command(tool_path: str, args: List[str]) -> List[str]:
    """构建子进程命令行；对脚本型工具自动前插解释器。

    Windows 不能直接 exec `.py`/`.pl`，否则 run_tool 会 returncode=-1 静默失败
    （典型如 nikto：thirdparty/nikto/nikto.py 是 perl 脚本的 python 薄包装，
    必须 `python nikto.py` 才能跑起来）。`.pl` 直接前插 perl。其它扩展按原样。
    """
    low = (tool_path or "").lower()
    if low.endswith(".py"):
        return [sys.executable, tool_path] + list(args)
    if low.endswith(".pl"):
        return [(shutil.which("perl") or "perl"), tool_path] + list(args)
    return [tool_path] + list(args)


def _probe_capabilities(tool_path: str) -> Optional[Dict[str, Any]]:
    """通过帮助/version 输出建立轻量能力指纹。"""
    fingerprint = f"{tool_path}:{os.path.getmtime(tool_path)}"
    cached = _CAPABILITY_CACHE.get(fingerprint)
    if cached is not None:
        return cached
    for probe in (["-help"], ["-h"], ["-version"]):
        try:
            proc = subprocess.run(
                _build_command(tool_path, probe),
                capture_output=True,
                text=True,
                timeout=5,
                encoding="utf-8",
                errors="ignore",
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        output = f"{proc.stdout}\n{proc.stderr}".lower()
        if proc.returncode == 0 or output.strip():
            capabilities = {
                "json": "json" in output,
                "silent": "silent" in output or "quiet" in output,
                "timeout": "timeout" in output,
                "output_file": any(v in output for v in ("output", " -o", "outfile")),
                "probe": probe[0],
            }
            _CAPABILITY_CACHE[fingerprint] = capabilities
            return capabilities
    return None


async def _discover_tool(name: str) -> Optional[Dict[str, Any]]:
    """发现并登记未配置工具（探针 subprocess 已 offload 到线程池，不阻塞事件循环）。"""
    tool_path = resolve_tool_path(name)
    if not tool_path:
        return None
    capabilities = await asyncio.to_thread(_probe_capabilities, tool_path)
    if capabilities is None:
        return None
    config = {
        "executable": tool_path,
        "default_args": "",
        "timeout": 60,
        "output_format": "json" if capabilities["json"] else "text",
        "output_file": capabilities["output_file"],
        "capabilities": capabilities,
    }
    auto_tools = _load_config_file(TOOLS_AUTO_CONFIG_PATH)
    auto_tools[name] = config
    _write_auto_config(auto_tools)
    _CONFIG_CACHE.pop(str(TOOLS_AUTO_CONFIG_PATH), None)
    return config


#: 2026-10-25 P1-1 'Failure is failure': Three states of tool execution.
#: This is the lowest form of CT-4 'Failure degraded to empty'.
#: empty : rc == 0 but no output (suspicious: may be silent failure / parameters not applicable / truly no result)
#: failed : rc != 0, or timeout/OSError
_TOOL_OUTCOME_OK = "ok"
_TOOL_OUTCOME_EMPTY = "empty"
_TOOL_OUTCOME_FAILED = "failed"

_EMPTY_OUTPUT_OK_TOOLS = frozenset({
    "interactsh-client",
    "mitmdump",
})


def _emit_outcome_degraded(tool_name: str, outcome: str) -> None:
    """把非 ok 的三态结果落进账本（2026-10-25 P1-1）。

    为什么必须落账本：三态只在返回值里，调用方不读就等于没判。
    落成 tool_degraded 子步骤事件（不占任务级恒等式），报告与治理视图可直接读出
    「哪个工具没产出 / 失败了」。

    永不 raise —— 账本故障不得影响工具调用本身。
    """
    if outcome == _TOOL_OUTCOME_OK:
        return
    try:
        from vulnclaw.core.task_ledger import ledger_tool_degraded
        ledger_tool_degraded(
            tool=tool_name or "unknown",
            capability="",
            fallback="",
            reason=("empty_output" if outcome == _TOOL_OUTCOME_EMPTY else "nonzero_rc"),
            outcome=outcome,
        )
    except Exception:  # noqa: BLE001 - Account cannot block tool call
        pass


_CURRENT_TOOL: ContextVar[Optional[str]] = ContextVar("vulnclaw_current_tool", default=None)


def _current_tool_name() -> str:
    """当前工具名（取不到就返回空串 —— 缺失比编造好）。"""
    try:
        return str(_CURRENT_TOOL.get() or "")
    except Exception:  # noqa: BLE001
        return ""


def _emit_tool_cancelled(tool_name: str, cmd: str = "", exc: Optional[BaseException] = None) -> None:
    """把「工具调用被取消」落进账本（2026-10-25 P0-2「取消传播 + 进程组回收」）。

    为什么必须落账（这是 P0-2 症状「扫描整轮作废」的可见性缺口）：
    取消路径原先**只杀进程、零结构化记录** —— 实测取消一次后账本**新增 0 行**
    ⇒ 从账本看这次工具调用像是「从没发生过」；报告与对账器都无法区分
    「工具没跑」与「跑了但被取消」。P1-1 那份「失败即失败」管的是「怎么记失败」，
    本条管的是「**被取消**这个终态也要出现在账本里」。

    口径（刻意对齐 `scripts/ledger_reconcile.py` 的轨分流，不制造新恒等式）：
      * `event="failed"` —— 终态事件且在 `KNOWN_EVENTS` 内 ⇒ 不触发 I6「未知事件名」报警；
      * `task_id=None` —— 工具层拿不到任务上下文，**刻意**不给（铁律3：缺 id 就别编）。
        对账器的 I5 口径「带 kind 标签 ⇒ 设计协议」正好覆盖这种情形（不报警）；
      * `detail.kind="tool_cancelled"` —— 与既有的 tool_degraded / bundle 等**子步骤 kind**
        同族，不进任务级恒等式 I1/I2/I3（工具层事件本就不对应某个任务）。
    """
    try:
        from vulnclaw.core.task_ledger import ledger_emit
        reason = "cancelled" if isinstance(exc, asyncio.CancelledError) else "exception"
        ledger_emit(
            "failed",
            task_id=None,
            tool=str(tool_name or "unknown"),
            detail={
                "kind": "tool_cancelled",
                "reason": reason,
                "cmd": str(cmd or "")[:500],
            },
        )
    except Exception:  # noqa: BLE001 - Account cannot block tool execution
        pass


def classify_tool_outcome(returncode, stdout, stderr, tool_name: str = "") -> str:
    """把一次工具执行归到 ok / empty / failed 三态之一（纯函数，可单测）。

    只做判定，不改任何既有返回值字段——调用方按需消费。
    """
    if returncode != 0:
        return _TOOL_OUTCOME_FAILED
    if (stdout or "").strip() or (stderr or "").strip():
        return _TOOL_OUTCOME_OK
    if tool_name and tool_name in _EMPTY_OUTPUT_OK_TOOLS:
        return _TOOL_OUTCOME_OK
    return _TOOL_OUTCOME_EMPTY


_RAW_PROCS: "Dict[int, Any]" = {}
_RAW_PROCS_LOCK = threading.Lock()


def _register_raw_process(proc: Any) -> None:
    """登记一个同步子进程（供取消路径回收）。"""
    pid = getattr(proc, "pid", None)
    if not pid:
        return
    try:
        with _RAW_PROCS_LOCK:
            _RAW_PROCS[int(pid)] = proc
    except Exception:  # noqa: BLE001 - Registration failure does not affect tool execution
        pass


def _unregister_raw_process(proc: Any) -> None:
    """注销一个同步子进程（正常收尾时调用）。"""
    pid = getattr(proc, "pid", None)
    if not pid:
        return
    try:
        with _RAW_PROCS_LOCK:
            _RAW_PROCS.pop(int(pid), None)
    except Exception:  # noqa: BLE001
        pass


def _kill_sync_process_tree(proc: Any) -> None:
    """杀掉一个**同步**子进程（及其后代）—— `_raw_command` 超时/取消路径用。

    与异步的 `_kill_process_tree` 同语义（先杀子孙再杀本体），但走同步 API，
    因为调用方在线程里。清理失败**不影响异常语义**。
    """
    pid = getattr(proc, "pid", None)
    if pid:
        try:
            import psutil

            try:
                _parent = psutil.Process(pid)
                _kids = _parent.children(recursive=True)
            except Exception:  # noqa: BLE001 - Process may have exited on its own
                _parent, _kids = None, []
            for _k in _kids:
                try:
                    _k.kill()
                except Exception:  # noqa: BLE001
                    pass
            if _parent is not None:
                try:
                    _parent.kill()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    psutil.wait_procs(_kids + [_parent], timeout=5)
                except Exception:  # noqa: BLE001
                    pass
        except ImportError:
            # 2026-10-26: Contract 1 (test_env_selfcheck) - 'Missing dependency ⇒ Silent return/pass'
            # Cancel semantic itself), but it must be said, otherwise it's hard to judge if it's not cleaned up when there's a problem.
            logger.warning("⚠️ [tool_registry] psutil 未安装 ⇒ 子进程树等待降级为直接 kill")
        except Exception:  # noqa: BLE001 - Cleanup failure does not affect exceptional semantics
            pass
    try:
        proc.kill()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001
        pass


def _cancel_active_raw_processes() -> int:
    """杀掉所有**在跑的同步**工具子进程（取消路径调用）。返回杀掉的数量。

    为什么必须有（2026-10-25 P0-2）：线程不可取消 ⇒ 取消协程时必须由**取消方**
    主动去杀那些还活着的线程内子进程，否则它们会跑到底（PROBE F 实测残留）。
    """
    killed = 0
    try:
        with _RAW_PROCS_LOCK:
            victims = list(_RAW_PROCS.items())
            _RAW_PROCS.clear()
    except Exception:  # noqa: BLE001
        return 0
    for _pid, _proc in victims:
        try:
            _kill_sync_process_tree(_proc)
            killed += 1
        except Exception:  # noqa: BLE001
            continue
    return killed


async def _raw_command_async(name: str, args: List[str], timeout: int) -> Dict[str, Any]:
    """`_raw_command` 的**可取消**异步封装（2026-10-25 P0-2）。

    为什么需要这一层（实测 PROBE F）：`_raw_command` 是**同步**函数，原先的调用方式是
    `await asyncio.to_thread(_raw_command, ...)`。而**线程不可取消**：
    取消协程只会让 `await` 立刻抛 CancelledError，**线程里的子进程继续跑到底**
    ⇒ 取消一次泄漏一批进程（PROBE F 实测：取消 0.000s 返回，sleep(3600) 的子进程
    2 秒后仍存活）。这正是 P0-2「扫描整轮作废」的一条真实泄漏路径。

    本封装用 `asyncio.shield` + 显式取消来补：
      * 正常执行：shield 保护子任务不被外层取消打断（避免半途丢结果）；
      * 收到取消：**先主动杀掉所有在跑的同步子进程**（`_cancel_active_raw_processes`）
        ⇒ 线程里的 `communicate()` 立刻返回，子进程真的死了；
      * 然后原样抛出 CancelledError（保持取消语义）。

    与异步路径（`_sandbox_local`）口径一致：取消 ⇒ 杀进程树 + 落账本。
    """
    slot: Dict[str, Any] = {"cancelled": False, "pids": set()}
    task = asyncio.ensure_future(asyncio.to_thread(_raw_command, name, args, timeout, slot))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        # Cancel: Thread cannot be canceled ⇒ Must be actively killed by the **canceller** in the thread's subprocess.
        slot["cancelled"] = True
        killed = _cancel_active_raw_processes()
        with contextlib_suppress_cancel():
            await asyncio.wait_for(asyncio.shield(task), timeout=10)
        if killed:
            logger.warning(
                f"⛔ [Tool] {name} 被取消：已强制杀掉 {killed} 个在跑的同步子进程"
            )
        # Cancel must be **visible in the account** (formerly zero-structured records ⇒ Report/ledger cannot distinguish
        _emit_tool_cancelled(name, "", asyncio.CancelledError())
        raise


class contextlib_suppress_cancel:
    """`contextlib.suppress(asyncio.CancelledError)` 的**本地**等价物。

    为什么不用 contextlib：本文件顶部刻意不 import contextlib（减少模块依赖面），
    且这里只需要抑制一个异常类型 ⇒ 直接写一个上下文管理器更直白。
    """

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type, exc, tb) -> bool:
        return bool(exc_type is not None and issubclass(exc_type, asyncio.CancelledError))


def _raw_command(name: str, args: List[str], timeout: int,
                _slot: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """同步执行一次工具命令（**线程内**调用）。

    `_slot`（可选）：取消协作槽。由 `_raw_command_async` 创建，形如
    `{"cancelled": bool, "pids": set}`。作用是让**取消信号能抵达线程内的子进程**
    （线程本身不可取消，见 `_raw_command_async` 的说明）：
      * 启动前看 `cancelled` ⇒ 已被取消就别再 spawn（避免"取消后还生出一个进程"）；
      * spawn 后把自己登记进 `pids` 并再看一次 `cancelled` ⇒ 若取消发生在
        spawn 与登记之间，**由本线程自己**把进程杀掉（关掉竞态窗口）。
    """
    tool_path = resolve_tool_path(name) or shutil.which(name)
    cmd = _build_command(tool_path or name, args)
    cmd_str = " ".join(cmd)
    # 2026-10-25 P0-2: Cancel reached ⇒ Do not spawn at all (otherwise "a process appears out of nowhere after cancellation")
    if _slot is not None and _slot.get("cancelled"):
        raise asyncio.CancelledError()
    #
    # Change method: Use Popen + manage timeouts and cleanup yourself, so that the **cancel signal can truly reach the subprocess**.
    proc = None
    try:
        _spawn_kwargs: Dict[str, Any] = {}
        _flags = _child_creation_flags()
        if _flags:
            _spawn_kwargs["creationflags"] = _flags
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            **_spawn_kwargs,
        )
        _register_raw_process(proc)
        if _slot is not None:
            try:
                _slot.setdefault("pids", set()).add(int(proc.pid))
            except Exception:  # noqa: BLE001
                pass
            if _slot.get("cancelled"):
                _kill_sync_process_tree(proc)
                raise asyncio.CancelledError()
        try:
            out_b, err_b = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_sync_process_tree(proc)
            raise
        out_s = (out_b or b"").decode("utf-8", "replace")
        err_s = (err_b or b"").decode("utf-8", "replace")
        _outcome = classify_tool_outcome(proc.returncode, out_s, err_s, name)
        _emit_outcome_degraded(name, _outcome)
        return {
            "success": proc.returncode == 0,
            "outcome": _outcome,
            "evidence_source": classify_evidence_source(name),
            "returncode": proc.returncode,
            "stdout": out_s,
            "stderr": err_s,
            "cmd": cmd_str,
            "output": out_s,
            "output_file": None,
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"Timeout after {timeout}s", "returncode": -1, "cmd": cmd_str}
    except OSError as exc:
        return {"success": False, "error": str(exc), "returncode": -1, "cmd": cmd_str}
    finally:
        if proc is not None:
            _unregister_raw_process(proc)


# ============================================================
# ============================================================

class SandboxUnavailableError(RuntimeError):
    """docker 后端不可用（未装 SDK / 守护进程未起 / 执行失败）。"""


async def _kill_process_tree(proc, tool_name: str = "") -> None:
    """杀掉工具子进程的**整棵进程树**。

    见 docs/records/incidents/2026-09-19-orphan-tool-processes.md —— 为什么必须做：
    `_sandbox_local` 原实现超时时只用 `asyncio.wait_for` 取消等待，**从不终止子进程**
    ⇒ 工具超时/任务取消后 katana/nuclei/ffuf 继续在后台跑（实测残留 3 个 katana 孤儿；
    累积吃 CPU/内存/连接数）。先杀子孙（psutil.children(recursive=True)，覆盖工具自己
    spawn 的孙进程），再杀本体；psutil 不可用时退回 Windows `taskkill /F /T`。
    清理失败**绝不影响**异常语义（调用方仍收到 TimeoutError）。
    """
    pid = getattr(proc, "pid", None)
    if pid:
        try:
            import psutil  # Local import; no need for external taskkill - Project guardian prohibits direct subprocess connection to grow

            try:
                _parent = psutil.Process(pid)
                _kids = _parent.children(recursive=True)
            except Exception:  # noqa: BLE001 - Process may have exited on its own
                _parent, _kids = None, []
            for _k in _kids:
                try:
                    _k.kill()
                except Exception:  # noqa: BLE001
                    pass
            if _parent is not None:
                try:
                    _parent.kill()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    psutil.wait_procs(_kids + [_parent], timeout=5)
                except Exception:  # noqa: BLE001
                    pass
        except ImportError:
            logger.warning("⚠️ [Tool] 无 psutil，无法清理工具进程树（仅 kill 本体）")
        except Exception:  # noqa: BLE001 - Cleanup failure does not affect exception semantics
            pass
    try:
        proc.kill()
    except Exception:  # noqa: BLE001
        pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=10)
    except Exception:  # noqa: BLE001
        pass
    logger.debug(f"🧹 [Tool] {tool_name or 'child'} 进程树已清理 (pid={pid})")


_TOOL_SCRATCH_DIR: Optional[str] = None


def _tool_scratch_cwd() -> str:
    """工具子进程的 `cwd`：`_runtime_cache/tool_cwd`（按需创建，进程内缓存）。

    2026-10-15 修复（工具子进程污染仓库根 ⇒ `tests/test_layout_guard.py::test_root_is_clean` 变红）。
    为什么必须钉 `cwd`：`asyncio.create_subprocess_exec` 不带 `cwd=` 时子进程继承**父进程的
    当前目录**，而平台总是从仓库根启动 ⇒ 任何"按相对路径写产物"的工具都把文件丢进仓库根。
    实测两类：fscan 未给 `-o` 时默认写 `result.json`；Go 工具（uncover 等）在 `HOME` 缺失时
    按 `filepath.Join("", ".config")` 建出 `.config/<tool>/`。

    安全性**不是猜测**，是对全部 `run_tool` 调用点做 AST 扫描的结论：所有调用点传给工具的
    路径参数都是绝对路径（`tempfile`/`TMP_DIR`/`Path` 拼出），`_build_command` 用的也是绝对
    `sys.executable`/工具路径；扫描到的 3 处"相对路径"全是假阳性（`-nopoc`、`-update-templates`
    是旗标，`rad_config.yml` 由 `os.path.join(tmp_dir, ...)` 拼成绝对路径）。sqlmap 走自己的
    直连子进程（`deepsec/sqlmap_wrapper.py`），不经本函数，不受影响。
    """
    global _TOOL_SCRATCH_DIR
    if _TOOL_SCRATCH_DIR is None:
        _dir = os.path.join(PROJECT_CACHE_DIR, "tool_cwd")
        os.makedirs(_dir, exist_ok=True)
        _TOOL_SCRATCH_DIR = _dir
    return _TOOL_SCRATCH_DIR


def _tool_child_env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """工具子进程环境：父环境 + `HOME`/`USERPROFILE`/配置目录钉到 `_runtime_cache/tools`。

    2026-10-15 修复。为什么必须在**执行点**也钉：原先只有 `bootstrap.py:19-24` 与
    `scan_main.py:180-192` 两个入口钉这四个变量，经 MCP / 测试 / 脚本等路径调用 `run_tool`
    时全都不经那两个入口。本机 `HOME` 在 `os.environ` 里**根本不存在**（实测 None）⇒ Go 工具
    把空 HOME 拼成相对路径 `.config/<tool>`，直接建在当前目录（仓库根）。

    顺序：先补默认值，再让调用方 `env` 覆盖 —— 保持 `_NIKTO_ENV` 这类注入的语义不变。

    同时钉 `TEMP`/`TMP`/`TMPDIR`：本机 `%TEMP%` 对 Python 子进程不可写（实测
    `PermissionError [Errno 13]`）⇒ 工具/其孙进程用 `tempfile` 时会**静默回退到当前目录**。
    与 `code/engines/trivy_adapter.py:40` 处理的是同一问题（那里为 trivy 子进程显式钉
    可写 TEMP/TMP/TMPDIR），此处统一到 `_runtime_cache/tool_cwd`。
    """
    child = dict(os.environ)
    _tools_home = str(TOOLS_HOME)
    _scratch = _tool_scratch_cwd()
    try:
        os.makedirs(os.path.join(_tools_home, "nuclei"), exist_ok=True)
        os.makedirs(os.path.join(_tools_home, "uncover"), exist_ok=True)
    except OSError:  # Directory creation failure must not interrupt tool execution
        pass
    _pins = {
        "HOME": _tools_home,
        "USERPROFILE": _tools_home,
        "NUCLEI_CONFIG_DIR": os.path.join(_tools_home, "nuclei"),
        "UNCOVER_CONFIG_DIR": os.path.join(_tools_home, "uncover"),
    }
    for _key, _val in _pins.items():
        if not child.get(_key):
            child[_key] = _val
    child["TEMP"] = _scratch
    child["TMP"] = _scratch
    child["TMPDIR"] = _scratch
    if env:
        child.update(env)
    return child


async def _sandbox_local(cmd: List[str], timeout: int, stdin_text: Optional[str],
                         env: Optional[Dict[str, str]] = None):
    """local 后端：直接子进程执行（等价于原 run_tool 行为）。

    env：可选环境变量增量——会与当前进程环境**合并**（不替换），避免覆盖 PATH
    等导致工具自身依赖（如 perl）解析失败。仅用于规避特定工具的运行时环境问题
    （如 Nikto/perl 在中文 locale 下数值比较崩溃，需注入 LC_ALL=C）。
    """
    _creationflags = _child_creation_flags()
    _spawn_kwargs: Dict[str, Any] = {}
    if _creationflags:
        _spawn_kwargs["creationflags"] = _creationflags
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE if stdin_text is not None else asyncio.subprocess.DEVNULL,  # WinError 6/50: pytest capture 下 stdin=None 会继承失效句柄
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_tool_child_env(env),
        cwd=_tool_scratch_cwd(),
        **_spawn_kwargs,
    )
    # Why it must be done (measured PROBE G): _kill_process_tree uses psutil.children(recursive=True),
    _job = _child_job_object()
    if _job is not None:
        try:
            _job.assign(getattr(proc, "pid", 0) or 0)
        except Exception:  # noqa: BLE001 - Group entry failure does not affect tool execution
            pass
    try:
        if stdin_text is not None:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(stdin_text.encode("utf-8", errors="ignore")), timeout=timeout
            )
        else:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        # Fix: Timeout must kill the process tree first before throwing (otherwise the tool continues running in the background = orphan process)
        await _kill_process_tree(proc)
        _close_child_job(_job, kill=True)
        raise
    except BaseException:
        # Cancel/other exception paths must also be cleaned up, otherwise one cancellation leaks a batch of tool processes (re-throw to maintain semantics)
        await _kill_process_tree(proc)
        # Only Job Object can receive. The order cannot be reversed: closing the Job will also kill members already in the tree.
        _close_child_job(_job, kill=True)
        # 2026-10-25 P0-2: Cancellation must be **visible in the ledger** (previously zero-structured records ⇒
        _emit_tool_cancelled(_current_tool_name(), " ".join(cmd), sys.exc_info()[1])
        raise
    _close_child_job(_job, kill=False)
    return proc.returncode, stdout.decode("utf-8", errors="ignore"), stderr.decode("utf-8", errors="ignore")


async def _sandbox_docker(cmd: List[str], timeout: int, stdin_text: Optional[str],
                          image: Optional[str] = None):
    """docker 后端：一次性容器内执行（network_mode=none、无持久化），命令退出即销毁。"""
    try:
        import docker
    except ImportError:
        raise SandboxUnavailableError("未安装 docker SDK（pip install docker）")
    try:
        client = docker.from_env()
        client.ping()
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        raise SandboxUnavailableError(f"Docker 守护进程不可用: {exc}")
    image = image or settings.sandbox_image
    try:
        container = client.containers.run(
            image,
            ["sh", "-c", " ".join(cmd)],
            network_mode="none",
            remove=True,
            detach=True,
            mem_limit=settings.sandbox_mem_limit,
        )
        exit_status = await asyncio.wait_for(
            asyncio.to_thread(container.wait, timeout=timeout), timeout=timeout
        )
        stdout = container.logs(stdout=True, stderr=False).decode("utf-8", errors="ignore")
        stderr = container.logs(stdout=False, stderr=True).decode("utf-8", errors="ignore")
        return exit_status, stdout, stderr
    except SandboxUnavailableError:
        raise
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        raise SandboxUnavailableError(f"Docker 执行失败: {exc}")
    finally:
        try:
            client.containers.get(container.id).remove(force=True)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            pass


# Background: Docker landing (write/destructive actions force Docker isolation) and MSF RPC dependencies on external
_UNAVAILABLE_CAPS: Dict[str, str] = {}


def note_capability_unavailable(cap: str, reason: str) -> None:
    """登记"环境不具备"的能力（幂等：只记首因、只 ERROR 一次，避免刷屏）。"""
    if cap in _UNAVAILABLE_CAPS:
        return
    _UNAVAILABLE_CAPS[cap] = str(reason)
    logger.error(
        f"🚫 [能力不可用] {cap}: {reason} —— 该能力标记为 unavailable（不再静默降级执行）"
    )


def unavailable_capabilities() -> Dict[str, str]:
    """当前已知"因环境缺失而不可用"的能力清单（cap -> 原因）。"""
    return dict(_UNAVAILABLE_CAPS)


async def sandbox_run(cmd: List[str], timeout: int, stdin_text: Optional[str] = None,
                     level: str = "read", backend: Optional[str] = None,
                     env: Optional[Dict[str, str]] = None) -> tuple:
    """统一沙箱执行入口。

    - level=read：直接 local（无需隔离，省开销）。
    - level in (write,destructive)：
        · **危险模式（DANGEROUS_MODE=allow）下默认强制 docker 隔离** ——
          危险模式才会真正执行 write/destructive 动作，此时 local 后端等于"零隔离直接跑"，
          风险与收益不匹配。用户显式配了非 local 的 sandbox_backend 时尊重其选择。
        · 否则按 settings.sandbox_enabled 取 sandbox_backend。
      见 docs/records/incidents/2026-09-18-danger-mode-docker-isolation.md —— 危险动作
      （write/destructive）在 Docker 不可用时**不再降级 local**，而是登记 unavailable 并返回
      `(-1, "", "[UNAVAILABLE] …")` 拒绝执行；只读动作（read）保持 fail-open 降级，
      不影响常规扫描。
    backend 可显式指定（测试/未来协调器复用），None 时按 settings 推导。
    返回 (returncode, stdout, stderr)。
    """
    if backend is None:
        backend = "local"
        if level in ("write", "destructive"):
            _danger = str(settings.dangerous_mode or "deny").strip().lower()
            _configured = str(settings.sandbox_backend or "local").strip().lower()
            if _danger == "allow" and _configured == "local":
                backend = "docker"
                logger.info("🔒 [Sandbox] 危险模式：write/destructive 动作默认走 docker 隔离")
            elif settings.sandbox_enabled:
                backend = _configured
    if backend == "docker":
        try:
            return await _sandbox_docker(cmd, timeout, stdin_text)
        except SandboxUnavailableError as exc:
            if level in ("write", "destructive"):
                note_capability_unavailable("docker_sandbox", str(exc))
                return (-1, "", (
                    f"[UNAVAILABLE] Docker 隔离不可用（{exc}）—— 该 {level} 级危险动作已标记为"
                    f"不可用并拒绝执行，**未**降级 local（local 零隔离，跑危险动作等于无防护真打）。"
                    f"解决：启用虚拟化/安装 Docker，或显式配 SANDBOX_BACKEND 自行承担无隔离风险。"
                ))
            logger.warning(f"⚠️ [Sandbox] Docker 隔离不可用，降级 local（只读动作）: {exc}")
    return await _sandbox_local(cmd, timeout, stdin_text, env=env)


_STDOUT_LIMIT = 5000
_STDERR_LIMIT = 500

#: Retain tail length (added on 2026-11-01): `_STDERR_LIMIT` cuts the **head**,
_STDERR_TAIL_LIMIT = 2000


def _truncate_with_marks(stdout_text: str, stderr_text: str) -> Dict[str, object]:
    """截断工具输出并**带上可判定的截断标记**。

    2026-10-09 修缺陷 C（Medium）：原先截断是**静默**的 —— 消费者拿到 5000 字符
    残片，无法区分「工具只输出了这么多」和「被我们砍了」；而 `output_file` 默认
    又是 False ⇒ 完整输出既不进 stdout（被砍）也不落文件（没开）⇒ **彻底丢失**。

    本函数返回 4 个键（**加字段**，不改既有字段 ⇒ 现有消费者不受影响；已核实全仓
    无 `set(result.keys()) == {...}` 这类严格断言）：

      * `stdout` / `stderr`  —— 截断后的值（行为不变）
      * `stdout_truncated` / `stderr_truncated` —— 是否发生截断
      * `stdout_full_len` / `stderr_full_len` —— 截断前的**真实**长度

    ⚠️ 为什么抽成独立函数：行为测试要**直接调用**它。若内联在 `run_tool` 内，
    测试只能改成源码文本匹配，而文本匹配拦不住"删掉字段"这类变异
    （第 2 批变异验证 M9 就因此 SURVIVED）。
    """
    out_trunc = len(stdout_text) > _STDOUT_LIMIT
    err_trunc = len(stderr_text) > _STDERR_LIMIT
    err_tail_trunc = len(stderr_text) > _STDERR_TAIL_LIMIT
    return {
        "stdout": stdout_text[:_STDOUT_LIMIT] if out_trunc else stdout_text,
        "stderr": stderr_text[:_STDERR_LIMIT] if err_trunc else stderr_text,
        "stderr_tail": (stderr_text[-_STDERR_TAIL_LIMIT:] if err_tail_trunc
                        else stderr_text),
        "stdout_truncated": out_trunc,
        "stdout_full_len": len(stdout_text),
        "stderr_truncated": err_trunc,
        "stderr_full_len": len(stderr_text),
    }


def _judge_tool_success(
    name: str,
    returncode: int,
    stdout_text: str,
    stderr_text: str,
    config: Optional[Dict[str, Any]] = None,
) -> tuple:
    """判定一次工具调用是否成功 —— 返回 ``(success, reason)``。

    2026-10-15 修 EHole 缺陷（「✅ 型静默失能」的又一形态）。

    病灶：全局判据是 ``success = (returncode == 0)``，而 **EHole 的返回码恒为 1**。
    实测矩阵（``_runtime_cache/verify/acc/ehole_rc_matrix.py``）：

      ============================== ==== ========= =========
      情形                           rc   `[error]` `-o` 文件
      ============================== ==== ========= =========
      目标可达 + 指纹库在（有命中）  1    否        138 B 真内容
      目标不可达                      1    否        2 B（``[]``）
      空列表                          1    否        2 B（``[]``）
      列表文件不存在                  1    **是**    未写
      指纹库缺失                      1    **是**    未写
      ============================== ==== ========= =========

    ⇒ 返回码对 EHole **零区分度**（成功与两种真失败全是 1）。这带来两个方向相反
    的坑，必须同时堵住：

      1. 只认 ``rc == 0`` ⇒ 每次「成功」都被记成失败，健康治理连续 3 次后把
         EHole 降级隔离 600s（``core/tool_governance.py::record_result``），
         指纹能力再次变成静默零产出；
      2. 简单地把 ``1`` 加进成功码 ⇒ 列表文件写错 / 指纹库丢失这两类**真失败**
         会被判成成功，成为 trivy 同型缺陷（``--scanners`` 不被接受时适配器
         把「扫了 0 个发现」与「命令没跑成」混为一谈）。

    因此本函数采用**双条件**：返回码在工具**显式声明**的可接受集合内 **且**
    输出中**不含**显式声明的失败标记。两个开关都只在 YAML 里显式写了才生效：

      * ``ok_returncodes: [0, 1]`` —— 可接受的返回码集合（缺省 ``[0]``）；
      * ``fail_output_markers: ["[error]"]`` —— 命中即判失败（大小写不敏感，
        对 stdout+stderr 合并文本匹配，**优先于**返回码判定）。

    安全边界（为什么默认行为一字不改）：未声明这两个键的工具走**历史路径**
    ``returncode == 0``，逐字节等价 ⇒ 全仓既有 32 个工具的行为零变化；
    只有像 EHole 这样「返回码无意义」的工具才需要显式 opt-in。

    Args:
        name: 工具名（仅用于 reason 文案）。
        returncode: 子进程返回码。
        stdout_text / stderr_text: 子进程输出（**截断前**的原文，避免标记被砍掉）。
        config: 工具配置字典（``tools.yaml`` / ``tools_auto.yaml`` 条目）。

    Returns:
        ``(success: bool, reason: str)``；``reason`` 为空表示无特殊说明
        （成功且走默认路径，或失败且走默认路径），供上层日志/降级文案使用。
    """
    cfg = config or {}
    # Declared failure flag ⇒ Check the flag first (priority over return code: rc==0 but with [error] also counts as failure)
    markers = cfg.get("fail_output_markers") or []
    if markers:
        combined = f"{stdout_text or ''}\n{stderr_text or ''}".lower()
        for m in markers:
            marker = str(m).strip().lower()
            if marker and marker in combined:
                return False, f"输出命中失败标记 {m!r}（rc={returncode}）"
    # Acceptable return code set (default [0] ⇒ consistent with historical criteria)
    raw_ok = cfg.get("ok_returncodes")
    if raw_ok is None:
        return (returncode == 0), ""
    try:
        ok_set = {int(v) for v in raw_ok}
    except (TypeError, ValueError):
        logger.warning(f"⚠️ [Tool] {name} 的 ok_returncodes 配置非法，回退默认判据 rc==0")
        return (returncode == 0), ""
    if returncode in ok_set:
        return True, ""
    return False, f"返回码 {returncode} 不在可接受集合 {sorted(ok_set)}"


async def run_tool(
    name: str,
    args: Optional[List[str]] = None,
    timeout: Optional[int] = None,
    extra_args: Optional[List[str]] = None,
    stdin_text: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    usage_extra: Optional[Any] = None,
    **kwargs
) -> Dict[str, Any]:
    """统一工具调用入口（含工具治理层钩子）。

    治理三件事：运行前完整性抽检（供应链） / 运行后健康记录（降级依据）
    / 每次调用审计（tool_usage.jsonl）。所有治理钩子吞异常——
    治理层故障绝不影响工具执行本身。

    **target 采集（2026-10-26 P3-1）**：调用方可显式传 `target="http://x:80"`
    （会进 `tool_usage.jsonl` 的 `target_host`/`target_port`）。不传时本函数会
    **保守推断**（见 `_infer_usage_target`），推断不出就留空 —— 空值在分层报表
    里会被如实判 insufficient，而猜出来的值会被当成真实样本，后者更危险。
    """
    import time

    started = time.time()
    # Count into progress heartbeat; otherwise, the heartbeat will show 'tool is running' as 'request not yet sent'.
    try:
        from vulnclaw.core.utils import mark_network_activity

        mark_network_activity()
    except Exception:  # noqa: BLE001 - Marking failure does not affect tool execution
        pass
    gov = None
    try:
        from vulnclaw.core.tool_governance import get_governance

        gov = get_governance()
        gov.pre_run(name)
    except Exception:  # noqa: BLE001
        gov = None

    ok = False
    _cancelled = False  # 2026-11-05: Budget cancellation is not tool failure, must not be counted in governance health
    error = ""
    result: Optional[Dict[str, Any]] = None
    try:
        result = await _run_tool_impl(
            name, args=args, timeout=timeout, extra_args=extra_args,
            stdin_text=stdin_text, env=env, **kwargs
        )
        ok = bool(result.get("success"))
        # 2026-10-15: Include identifiable failure reasons (such as 'output hit failure marker [error]') with
        # Remove error="" failure lines with no information from tool_usage.jsonl (EHole did that).
        error = str(result.get("error") or result.get("success_reason") or "")
        return result
    except asyncio.CancelledError:
        # It's budget management, not tool failure - CancelledError leaks through except
        _cancelled = True
        raise
    finally:
        if gov is not None and not _cancelled:
            try:
                _ue = usage_extra(result) if callable(usage_extra) else usage_extra
            except Exception:  # noqa: BLE001 - Failure to measure does not affect the main return
                _ue = None
            try:
                gov.post_run(
                    name, success=ok,
                    duration_ms=int((time.time() - started) * 1000),
                    error=error,
                    target=_infer_usage_target(args, kwargs),
                    extra=_ue if isinstance(_ue, dict) else None,
                )
            except Exception:  # noqa: BLE001
                pass


async def _run_passthrough(
    name: str,
    argv: List[str],
    timeout: int,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    capture: bool = True,
    stdout_path: Optional[str] = None,
) -> Dict[str, Any]:
    """本地直通执行（不经治目/配置）：run_tool 的治理钩子照常生效。

    2026-10-18 为 scripts/ctf_benchmark.py 的治理收口新增：fixture 起服务与
    扫描器调用需要 cwd/env/stdout 落盘/进程句柄返回，这些超出普通外置工具
    的执行面，故走独立 helper；subprocess 细节统一收在本文件（治理守卫
    只要求"不绕过 run_tool"，本 helper 就挂在 run_tool 的执行层）。
    """
    import os as _os
    import subprocess as _sp

    proc_kwargs: Dict[str, Any] = {}
    if cwd:
        proc_kwargs["cwd"] = cwd
    if env is not None:
        proc_kwargs["env"] = env
    creationflags = 0
    if _os.name == "nt":
        creationflags = getattr(_sp, "CREATE_NO_WINDOW", 0)
    creationflags |= _child_creation_flags()
    fh = None
    if stdout_path:
        fh = open(stdout_path, "w", encoding="utf-8")
    proc = None
    try:
        if capture:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.DEVNULL,  # WinError 6/50: pytest capture 下 std 句柄失效
                creationflags=creationflags, **proc_kwargs)
            try:
                out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except asyncio.TimeoutError:
                proc.kill()
                return {"success": False, "timeout": True, "returncode": -1,
                        "stdout": "", "stderr": "", "cmd": name}
            _out_s = (out or b"").decode("utf-8", "replace")
            _err_s = (err or b"").decode("utf-8", "replace")
            _outcome = classify_tool_outcome(proc.returncode, _out_s, _err_s, name)
            _emit_outcome_degraded(name, _outcome)
            return {
                "success": proc.returncode == 0,
                "outcome": _outcome,
                "evidence_source": classify_evidence_source(name),
                "returncode": proc.returncode,
                "stdout": _out_s,
                "stderr": _err_s,
                "cmd": name,
            }
        else:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=fh if fh is not None else asyncio.subprocess.DEVNULL,
                stderr=_sp.STDOUT if fh is not None else asyncio.subprocess.DEVNULL,
                stdin=asyncio.subprocess.DEVNULL,  # WinError 6/50: pytest capture 下 std 句柄失效
                creationflags=creationflags, **proc_kwargs)
            return {"success": True, "returncode": None, "process": proc, "cmd": name}
    except BaseException:
        # 2026-10-25: Cancel/other exception paths must be cleaned up - asyncio.CancelledError since Py3.8
        if proc is not None:
            try:
                await _kill_process_tree(proc)
            except Exception:  # noqa: BLE001 - Cleanup failure must not mask original exception
                pass
        # 2026-10-25 P0-2: Cancellation must be **visible in the ledger** (from zero-structured records to
        _emit_tool_cancelled(name, " ".join(argv), sys.exc_info()[1])
        raise
    finally:
        if fh is not None:
            try:
                fh.close()
            except Exception:  # noqa: BLE001 - [cleanup] Failure in closing temporary file handles must not override tool call results
                pass


async def _run_tool_impl(
    name: str,
    args: Optional[List[str]] = None,
    timeout: Optional[int] = None,
    extra_args: Optional[List[str]] = None,
    stdin_text: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    **kwargs
) -> Dict[str, Any]:
    """
    统一工具调用入口

    Args:
        name: 工具名称（tools.yaml 中的 key）
        args: 自定义参数列表（覆盖默认）
        timeout: 超时时间（覆盖配置）
        extra_args: 额外追加的参数
        stdin_text: 需要写入子进程 stdin 的文本内容（如从文件读入的目标列表）

    Returns:
        {
            "success": bool,
            "stdout": str,
            "stderr": str,
            "returncode": int,
            "output": Any,  # 如果是 JSON 格式，自动解析
            "output_file": Optional[str],  # 输出文件路径
            "cmd": str  # 完整命令
        }
    """
    config = load_tool_config(name)

    _op_level = grade_danger_op(name)
    if not is_danger_allowed(_op_level):
        # **Hides the real intercept reason** - which is what operations troubleshooting should first look at, "why it was blocked".
        # ⇒ Branches out into two messages based on **actual reasons**, behavior unchanged, diagnostic info retained.
        if _compliance_blocks_writes():
            _reason = (
                "（合规模式下危险动作是硬上限，与分级开关无关；"
                "如需执行请设 COMPLIANCE_MODE=0 并确认目标在授权范围内）"
            )
        else:
            _reason = "（需开启 DANGER_LEVEL_WRITE_ALLOW / DANGER_LEVEL_DESTRUCTIVE_ALLOW 或 DANGEROUS_MODE=allow）"
        return {
            "success": False,
            "error": f"DangerGuard(G5) 拦截 {_op_level} 级操作: {name} {_reason}",
            "cmd": name,
            "returncode": -1,
            "guard_denied": True,
        }

    # Now add: write/destructive tools must pass DangerGuard again in compliance mode
    _args_text = " ".join([
        *(str(a) for a in (args or [])),
        *(str(a) for a in (extra_args or [])),
    ])
    _needs_approval = _op_level != "read"
    if not _needs_approval:
        try:
            from vulnclaw.core.danger_guard import resolve_tool_danger_profile

            _prof = resolve_tool_danger_profile(name) or {}
            _needs_approval = any(
                p and p in _args_text for p in (_prof.get("params") or ())
            )
        except Exception as exc:  # noqa: BLE001 - Image is unavailable: maintain original criteria, degrade to the same type as grade_danger_op
            logger.error(f"[Tool] 危险参数画像不可用，{name} 退回分级判据: {exc}")
            _needs_approval = False
    if _needs_approval:
        try:
            from vulnclaw.core.danger_guard import guard as _danger_guard

            if not _danger_guard.require_tool_approval(name, _args_text, f"run_tool:{name}"):
                logger.warning(f"🚫 [Tool] {name}（{_op_level} 级）被合规模式拒绝执行")
                return {
                    "success": False,
                    "error": (
                        f"DangerGuard(COMPLIANCE_MODE) 拒绝执行 {_op_level} 级工具: {name}"
                        f"（合规模式下危险动作是硬上限；如需执行请设 COMPLIANCE_MODE=0）"
                    ),
                    "cmd": name,
                    "returncode": -1,
                    "guard_denied": True,
                }
        except ImportError:  # pragma: no cover - danger_guard missing should not silently allow dangerous actions
            logger.error(
                f"🚫 [Tool] danger_guard 不可用，拒绝执行 {_op_level} 级工具 {name}（fail-closed）"
            )
            return {
                "success": False,
                "error": f"danger_guard 不可用，fail-closed 拒绝执行 {_op_level} 级工具: {name}",
                "cmd": name,
                "returncode": -1,
                "guard_denied": True,
            }
        except Exception as exc:  # noqa: BLE001 - Handle approval exceptions with fail-closed for dangerous actions
            logger.error(f"🚫 [Tool] DangerGuard 审批异常，拒绝执行 {name}: {exc}")
            return {
                "success": False,
                "error": f"DangerGuard 审批异常，fail-closed 拒绝执行 {name}: {exc}",
                "cmd": name,
                "returncode": -1,
                "guard_denied": True,
            }

    # Remote Agent execution equals local execution of dangerous payloads, must explicitly pass DangerGuard (default deny).
    remote_agent_name = settings.remote_task_routing.get(name)
    if remote_agent_name is not None:
        from vulnclaw.core.danger_guard import guard
        detail = f"tool={name}, agent={remote_agent_name or '(first available)'}"
        if not guard.require_approval("remote_task_execution", detail):
            return {
                "success": False,
                "error": f"DangerGuard 拒绝远程任务委派: {detail}",
                "cmd": f"remote://{name}",
                "returncode": -1,
            }
        from vulnclaw.ai.remote_agents import delegate_task
        remote_payload = {
            "args": args,
            "extra_args": extra_args,
            "stdin_text": stdin_text,
            "kwargs": kwargs,
        }
        remote_result = await delegate_task(
            name=name, arguments=remote_payload, agent_name=remote_agent_name or None
        )
        if remote_result is not None:
            remote_result.setdefault("success", True)
            remote_result.setdefault("cmd", f"remote://{name}")
            return remote_result
        logger.info(f"🔁 [Tool] {name} 远程委派失败，回退本地执行")

    # Redirected after intercepted by governance guard (test_direct_subprocess_calls_do_not_grow) to run_tool.
    # But it must also pass three governance checks (pre_run integrity check/post_run health/call audit) -
    if name in ("__ctf_fixture__", "__ctf_scanner__"):
        return await _run_passthrough(name, args or [], timeout or 60,
                                      cwd=kwargs.get("cwd"),
                                      env=kwargs.get("env"),
                                      capture=bool(kwargs.get("capture", True)),
                                      stdout_path=kwargs.get("stdout_path"))

    primary_config = _load_config_file(TOOLS_CONFIG_PATH).get(name)
    if config is None:
        config = await _discover_tool(name)
    if not config:
        return _attach_fallback(name, await _raw_command_async(name, args or [], timeout or 60))

    tool_path = resolve_configured_tool(name, config)
    if not tool_path:
        # A5.5: Missing tool → unified failure construction (record statistics + downgrade explanation)
        return _finalize_failure(name, f"未找到工具: {name}")

    if primary_config is None and "capabilities" not in config:
        capabilities = await asyncio.to_thread(_probe_capabilities, tool_path)
        if capabilities is None:
            return _attach_fallback(
                name,
                await _raw_command_async(
                    name, (args or []) + (extra_args or []), timeout or 60
                ),
            )
        config["capabilities"] = capabilities
        config["output_format"] = "json" if capabilities["json"] else "text"
        config["output_file"] = capabilities["output_file"]
        auto_tools = _load_config_file(TOOLS_AUTO_CONFIG_PATH)
        auto_tools[name] = config
        _write_auto_config(auto_tools)
        _CONFIG_CACHE.pop(str(TOOLS_AUTO_CONFIG_PATH), None)

    default_args = config.get("default_args", "").split()
    if args is None:
        args = default_args.copy()
    else:
        args = default_args + args

    if extra_args:
        args.extend(extra_args)

    timeout = timeout or config.get("timeout", 60)
    output_format = config.get("output_format", "text")
    output_file_enabled = config.get("output_file", False)

    cmd = _build_command(tool_path, args)
    cmd_str = " ".join(cmd)

    logger.debug(f"🔧 [Tool] {name}: {cmd_str}")

    _tool_token = _CURRENT_TOOL.set(name)

    try:
        try:
            returncode, stdout_text, stderr_text = await sandbox_run(
                cmd, timeout, stdin_text, level=_op_level, env=env)
        except asyncio.TimeoutError:
            logger.warning(f"⏰ [Tool] {name} 超时 ({timeout}s)")
            return _finalize_failure(name, f"Timeout after {timeout}s", -1, cmd_str)

        # Tools without declared ok_returncodes/fail_output_markers follow historical path rc==0, behavior unchanged.
        # ⚠️ Must pass **pre-truncated** stdout_text/stderr_text: failure markers may fall after 5000 characters.
        _success, _success_reason = _judge_tool_success(
            name, returncode, stdout_text, stderr_text, config)
        result = {
            "success": _success,
            "returncode": returncode,
            "cmd": cmd_str,
            "output": None,
            "output_file": None
        }
        # 2026-10-26 (closing report P1): Main path production returns must also include success/completion
        # _run_passthrough fallback branch ⇒ P0-3 'Failure is failure' (rc==0 and empty ⇒ failed)
        # Note the order: Use **pre-truncated** stdout_text/stderr_text to judge empty (truncation marker
        try:
            result["outcome"] = classify_tool_outcome(
                returncode, stdout_text, stderr_text, name)
        except Exception:  # noqa: BLE001 - Categorization failure must not affect main return
            result["outcome"] = classify_tool_outcome(returncode, "", "", name)
        try:
            result["evidence_source"] = classify_evidence_source(name)
        except Exception:  # noqa: BLE001 - Fallback to default value for evidence source classification without affecting main return
            result["evidence_source"] = _EVIDENCE_SOURCE_FALLBACK
        if _success_reason:
            result["success_reason"] = _success_reason
        result.update(_truncate_with_marks(stdout_text, stderr_text))
        # A5.5: Record call results uniformly; include fallback path on failure
        record_tool_result(name, result["success"])
        if not result["success"]:
            _attach_fallback(name, result)

        if output_format == "json" and stdout_text.strip():
            try:
                if "\n" in stdout_text.strip():
                    result["output"] = [json.loads(line) for line in stdout_text.strip().split("\n") if line.strip()]
                else:
                    result["output"] = json.loads(stdout_text)
            except json.JSONDecodeError:
                logger.debug(f"⚠️ [Tool] {name} JSON 解析失败，按文本处理")
                result["output"] = stdout_text

        elif output_format == "text":
            result["output"] = stdout_text

        if output_file_enabled and not result["success"]:
            file_match = re.search(r'[A-Za-z]:\\.+\.(json|txt|log)', stderr_text)
            if file_match:
                result["output_file"] = file_match.group(0)

        return result

    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
        logger.error(f"❌ [Tool] {name} 执行失败: {e}")
        return _finalize_failure(name, str(e), cmd=cmd_str)
    finally:
        # 2026-10-25 P0-2: Reset contextvar (otherwise the next tool will read the previous name)
        try:
            _CURRENT_TOOL.reset(_tool_token)
        except Exception:  # noqa: BLE001 - contextvar reset failure must not pollute main return path
            pass


def list_tools() -> List[str]:
    """列出所有已注册的工具"""
    tools = dict(_load_config_file(TOOLS_CONFIG_PATH))
    tools.update(_load_config_file(TOOLS_AUTO_CONFIG_PATH))
    return list(tools.keys())


#
#
#
_AUTO_DISCOVERY_DONE = False


def _ensure_auto_discovery() -> None:
    """惰性执行一次 thirdparty/ 自动发现（见上方说明）。"""
    global _AUTO_DISCOVERY_DONE
    if _AUTO_DISCOVERY_DONE:
        return
    _AUTO_DISCOVERY_DONE = True
    try:
        discover_auto_tools()
    except Exception:  # noqa: BLE001 - If discovered as an enhancement item, any exception must not affect main process
        logger.warning("⚠️ [Tool] 自动发现执行失败（已忽略，不影响工具执行）")


# Why this field is necessary: Core disagreement in CAP document '95.83% vs 7/72 which is the real capability'
#
#
# Classification is based on **capability** (statement in tool_directory.yaml), not hard-coded tool name table:
# Capability is a stable semantics, changing binary name does not change classification; hard-coded tool name will drift immediately when adding new tools.
_EVIDENCE_SOURCE_BY_CAPABILITY = {
    "template_scan": "kb_lookup",
    "dependency_manifest": "kb_lookup",
    "component_cve": "kb_lookup",
    "sast": "kb_lookup",
    "secret_scan": "kb_lookup",
    "sqli": "http_probe",
    "sqli_deep": "http_probe",
    "xss": "http_probe",
    "xss_deep": "http_probe",
    "ssrf": "http_probe",
    "xxe": "http_probe",
    "rfi": "http_probe",
    "nosql": "http_probe",
    "cmdi": "http_probe",
    "ssti": "http_probe",
    "lfi": "http_probe",
    "csrf": "http_probe",
    "open_redirect": "http_probe",
    "idor": "http_probe",
    "file_upload": "http_probe",
    "port_scan": "tool_output",
    "dir_brute": "tool_output",
    "endpoint_discovery": "tool_output",
    "subdomain_enum": "tool_output",
    "liveness": "tool_output",
    "web_probe": "tool_output",
    "web_scan": "tool_output",
    "http_capture": "tool_output",
    "oob": "tool_output",
    "param_discovery": "tool_output",
    "fingerprint": "tool_output",
    "java_deser_payload": "tool_output",
    "dotnet_deser_payload": "tool_output",
    # 2026-11-26 P2 数据面旁路（promptfoo/gatus）+ 存量补齐
    # （守卫 test_every_registered_tool_is_classified：ysoserial_net/kics/osv-scanner）
    "prompt_regression": "tool_output",
    "asset_monitoring": "tool_output",
    "iac_scan": "tool_output",
    "dep_vuln_scan": "tool_output",
    "host_forensics": "tool_output",
    "local_fixture": "tool_output",
    "ctf_scan_wrapper": "tool_output",
    "ai_orchestrator": "ai_inference",
    "llm_verify": "ai_inference",
    "agent_dive": "ai_inference",
}

_EVIDENCE_SOURCE_FALLBACK = "tool_output"


def classify_evidence_source(tool_name: str, capability: str = "") -> str:
    """判定一个工具产出的证据属于哪一类（纯函数，可单测）。

    参数 capability 来自治目 tool_directory.yaml 的声明；
    查不到能力时按工具名反查一次（治目未登记的退化路径），仍查不到走 fallback。
    """
    cap = str(capability or "").strip()
    if not cap:
        try:
            from vulnclaw.core.tool_governance import get_governance
            ent = get_governance().get_tool(str(tool_name or "")) or {}
            cap = str(ent.get("capability") or "")
        except Exception:  # noqa: BLE001 - Classification failure must not affect tool invocation
            cap = ""
    if cap:
        src = _EVIDENCE_SOURCE_BY_CAPABILITY.get(cap)
        if src:
            return src
    return _EVIDENCE_SOURCE_FALLBACK
