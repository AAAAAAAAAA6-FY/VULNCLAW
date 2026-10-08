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
import time
import yaml
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnclaw.config.settings import settings
from vulnclaw.core.logger import logger
from vulnclaw.core.utils import get_tool_path

TOOLS_CONFIG_PATH = Path(settings.thirdparty_dir) / "tools.yaml"
TOOLS_AUTO_CONFIG_PATH = TOOLS_CONFIG_PATH.with_name("tools_auto.yaml")
THIRDPARTY_PATH = TOOLS_CONFIG_PATH.parent
CONFIG_TTL = 60
_CONFIG_CACHE: Dict[str, Any] = {}
_PATH_CACHE: Dict[str, Optional[str]] = {}
_CAPABILITY_CACHE: Dict[str, Dict[str, Any]] = {}

# A5.5: 工具失败替代链——主工具缺失/失败时附降级路径（信息性，不改变 success 语义）
_TOOL_FALLBACKS: Dict[str, str] = {
    "nuclei": "本地规则引擎（vulnclaw 30 检测引擎）",
    "ffuf": "本地目录枚举（engines 目录引擎）",
    "subfinder": "本地被动子域（crt.sh / DNS 查询）",
    "waybackurls": "本地 URL 收集（gau/wayback API 直连）",
    "gau": "本地 URL 收集（Wayback CDX API 直连）",
    "naabu": "本地端口扫描（python-socket 探测）",
    "nmap": "本地端口扫描（python-socket 探测）",
    "katana": "本地爬虫（aiohttp 链接提取）",
    "dalfox": "本地 XSS 引擎（xss_echo 规则）",
}
# 工具调用统计（成功/失败/降级）。写入方是 `record_tool_result`（run_tool 全路径），
# 读取方**只有**本文件的 `get_tool_stats`；全仓暂无消费者（2026-10-04 复核：grep 零命中，
# 无动态访问），即"Agent 成功率排序"尚未接线——别把它当成已接线的排序依据。
_TOOL_CALL_STATS: Dict[str, Dict[str, int]] = {}

# G5: 危险操作三级分级（read 只读 / write 写 / destructive 破坏性）
# 单一数据源在 `core/danger_guard.py::TOOL_DANGER_PROFILES`（2026-10-03 G-04 合并）；
# 本文件**不再持有分级表**，分级一律经 `danger_guard.tool_danger_level()` 现查。
# 为什么必须合并：此前分级表在本文件、参数黑名单与工具名→危险 op 别名表在 danger_guard，
# **两处各写一份且语义不一致** —— 旧表只列了 4 个 msf 系名字，于是 sqlmap/nmap/curl/
# nikto/nuclei/EHole/interactsh-client 一律被分级为 `read` ⇒ `is_danger_allowed=True`
# ⇒ `run_tool` 的执行前拦截点形同虚设（实测 `_run_tool_impl` 里 `compliance` 零命中）。
# 现在"某工具危不危险、危到什么级别、有哪些越界参数"只有一处定义。
# 未在画像表里登记的工具 = read（不阻断正常扫描）。
# 向后兼容面是 `grade_danger_op()`（调用方唯一入口，签名不变）+ danger_guard 侧的
# `DANGEROUS_TOOL_PARAMS`；旧的 `_DANGER_LEVELS` 派生视图零消费，已于 2026-10-04 删除。
try:  # pragma: no cover - 导入失败时退化为"全部 read"，绝不让工具层崩在导入期
    from vulnclaw.core.danger_guard import tool_danger_level as _tool_danger_level
except Exception:  # noqa: BLE001
    def _tool_danger_level(_name: str) -> str:
        return "read"


_LEVEL_RANK = {"read": 0, "write": 1, "destructive": 2}


def grade_danger_op(op_name: str) -> str:
    """G5: 返回操作危险级别（read/write/destructive）。未知工具默认 read（不阻断扫描）。"""
    try:
        level = _tool_danger_level((op_name or "").lower())
    except Exception:  # noqa: BLE001 - 分级绝不影响工具执行
        level = "read"
    if level not in _LEVEL_RANK:
        level = "read"
    return level


def is_danger_allowed(level: str) -> bool:
    """G5: 依据 settings 判断该危险级别当前是否允许执行。"""
    if level == "read":
        return True
    if level == "write":
        return bool(settings.danger_level_write_allow or settings.dangerous_mode == "allow")
    if level == "destructive":
        return bool(settings.danger_level_destructive_allow or settings.dangerous_mode == "allow")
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


def _finalize_failure(name: str, error: str, returncode: int = -1, cmd: str = "") -> Dict[str, Any]:
    """A5.5: 统一构造失败结果：记录统计 + 附降级说明。"""
    record_tool_result(name, False)
    result = {"success": False, "error": error, "returncode": returncode, "cmd": cmd}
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


# 自动发现允许的最大相对路径深度：thirdparty/<tool>.exe（1 层）
# 或 thirdparty/<dir>/<tool>.exe（2 层，目录型分发）。
_AUTO_DISCOVERY_MAX_DEPTH = 2

# 明确排除的顶层目录前缀：这些是"人工交互式套件"而非可编排的扫描工具，
# 其内部/启动脚本被登记只会污染 Agent 工具表（实测曾出现
# Burp Suite_CN.bat / Burp Suite_EN.bat / Burp Suite_Keygen.bat / 清除数据.bat）。
_AUTO_DISCOVERY_EXCLUDE_PREFIXES = ("BurpSuite",)


def _auto_discovery_included(executable: Path) -> bool:
    """该可执行文件是否应被自动登记为受管工具。

    只接受 thirdparty/<tool>.exe 与 thirdparty/<dir>/<tool>.exe 两种布局。更深的层
    属于"第三方工具自带的内部二进制"，它们不是扫描工具：
      • BurpSuite V2026.7.3/jre/bin/{java,javac,javaw,jdb,keytool,jabswitch,
        jaccessinspector,jaccesswalker,kinit,klist,ktab,rmiregistry,serialver}.exe
      • OneForAll/thirdparty/massdns/…/massdns.exe（OneForAll 自带子依赖）
    实测这些会被 rglob 抓进 tools_auto.yaml，把 Agent 的工具清单冲成噪音
    （曾出现 java/javac/jdb/keytool/klist/ktab/rmiregistry 等伪工具）。
    """
    if not _executable_candidates(executable):
        return False
    try:
        rel_parts = executable.relative_to(THIRDPARTY_PATH).parts
    except ValueError:  # 不在 thirdparty 下（理论不可达）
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

    # 剪枝 1：历史遗留的越界条目（旧版 rglob 无深度限制写入的 JRE/子依赖噪音）
    # 剪枝 2：二进制已不存在的失效条目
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


def _load_config_file(path: Path) -> Dict[str, Any]:
    key = str(path)
    now = time.monotonic()
    cached = _CONFIG_CACHE.get(key)
    if cached and now - cached["time"] < CONFIG_TTL:
        return cached["data"]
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
    except Exception:  # noqa: BLE001 - 配置异常按不禁用处理（保持旧行为）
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
        import psutil  # 本地导入：无 psutil 时直接跳过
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
            except Exception:  # noqa: BLE001 - 单个工具解析失败不影响其它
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
                    continue  # 父进程仍在 → 归属活跃扫描，跳过
                _p.kill()
                killed += 1
            except Exception:  # noqa: BLE001 - 单个进程失败继续
                continue
    except Exception:  # noqa: BLE001
        return killed
    if killed:
        logger.warning(f"🧹 [ToolReap] 启动清理：已终止 {killed} 个父进程已消失的残留工具进程")
    return killed


_JOB_HANDLE = None  # 保持句柄存活到进程结束（句柄关闭 = 触发 kill-on-close）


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
            # 已在别的 Job 里（旧系统不允许嵌套）→ 静默降级，靠 reap/超时清理兜底
            return False
        _JOB_HANDLE = h_job
        logger.info(
            "🧷 [JobObject] 已启用 kill-on-close：本进程退出（含被强杀/手动结束任务）"
            "将自动带走全部工具子进程"
        )
        return True
    except Exception as exc:  # noqa: BLE001 - 失败静默，绝不影响扫描
        logger.debug(f"[JobObject] 启用失败（忽略）: {exc}")
        return False


def resolve_tool_path(name: str) -> Optional[str]:
    """解析工具路径，并缓存结果。

    2026-09-19：顶部先判 `TOOL_DENYLIST`（is_tool_denied）——这是**单一收口点**，
    `tool_available` 与 `run_tool` 都经它，禁用后两者口径一致（不会"判定可用却跑不了"）。
    """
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
    except Exception:  # noqa: BLE001 - 可用性判定绝不抛错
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
    # 无损加速：-help/-version 探针是同步 subprocess（最坏 3×5s），
    # 直接在 async 上下文里跑会阻塞整个事件循环，这里扔进线程池。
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


def _raw_command(name: str, args: List[str], timeout: int) -> Dict[str, Any]:
    tool_path = resolve_tool_path(name) or shutil.which(name)
    cmd = _build_command(tool_path or name, args)
    cmd_str = " ".join(cmd)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="ignore",
        )
        return {
            "success": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "cmd": cmd_str,
            "output": proc.stdout or "",
            "output_file": None,
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"Timeout after {timeout}s", "returncode": -1, "cmd": cmd_str}
    except OSError as exc:
        return {"success": False, "error": str(exc), "returncode": -1, "cmd": cmd_str}


# ============================================================
# P3-1: 沙箱执行层（strix 式 run_in_sandbox）—— 高危动作隔离执行
# 默认 local 后端（等同原 run_tool 行为，零隔离但集中审计）；配置
# sandbox_backend=docker 且 Docker 可用时，write/destructive 工具改走容器隔离执行。
# 默认关闭，开启即生效；docker 后端不可用时明确告警并降级 local。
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
            import psutil  # 本地导入；不用外挂 taskkill —— 项目守卫禁止直连 subprocess 增长

            try:
                _parent = psutil.Process(pid)
                _kids = _parent.children(recursive=True)
            except Exception:  # noqa: BLE001 - 进程可能已自行退出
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
        except Exception:  # noqa: BLE001 - 清理失败不影响异常语义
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


async def _sandbox_local(cmd: List[str], timeout: int, stdin_text: Optional[str],
                         env: Optional[Dict[str, str]] = None):
    """local 后端：直接子进程执行（等价于原 run_tool 行为）。

    env：可选环境变量增量——会与当前进程环境**合并**（不替换），避免覆盖 PATH
    等导致工具自身依赖（如 perl）解析失败。仅用于规避特定工具的运行时环境问题
    （如 Nikto/perl 在中文 locale 下数值比较崩溃，需注入 LC_ALL=C）。
    """
    child_env = None
    if env:
        child_env = dict(os.environ)
        child_env.update(env)
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE if stdin_text is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=child_env,
    )
    try:
        if stdin_text is not None:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(stdin_text.encode("utf-8", errors="ignore")), timeout=timeout
            )
        else:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        # 修复：超时必须先杀掉进程树再抛出（否则工具在后台继续跑 = 孤儿进程）
        await _kill_process_tree(proc)
        raise
    except BaseException:
        # 取消/其它异常路径同样要清理，否则取消一次就泄漏一批工具进程（重新抛出保持语义）
        await _kill_process_tree(proc)
        raise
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
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        raise SandboxUnavailableError(f"Docker 执行失败: {exc}")
    finally:
        try:
            client.containers.get(container.id).remove(force=True)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            pass


# ===== 能力可用性登记（2026-09-20）=====
# 背景：Docker 落地（write/destructive 危险动作强制 docker 隔离）与 MSF RPC 这类依赖外部
# 环境的**危险能力**，过去在环境不具备时是"告警一句 + 静默降级 local"。问题是 local 后端
# **零隔离**，等于把"危险动作"降级成"无隔离真跑"，使用者还会以为隔离生效了。
# 现在：环境不具备 ⇒ 显式登记 unavailable 并**拒绝执行**（不再静默降级），启动总览直接列出。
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


#: stdout / stderr 的截断上限（与截断标记配套；改动须同步 `_truncate_with_marks`）
_STDOUT_LIMIT = 5000
_STDERR_LIMIT = 500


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
    return {
        "stdout": stdout_text[:_STDOUT_LIMIT] if out_trunc else stdout_text,
        "stderr": stderr_text[:_STDERR_LIMIT] if err_trunc else stderr_text,
        "stdout_truncated": out_trunc,
        "stdout_full_len": len(stdout_text),
        "stderr_truncated": err_trunc,
        "stderr_full_len": len(stderr_text),
    }


async def run_tool(
    name: str,
    args: Optional[List[str]] = None,
    timeout: Optional[int] = None,
    extra_args: Optional[List[str]] = None,
    stdin_text: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    **kwargs
) -> Dict[str, Any]:
    """统一工具调用入口（含工具治理层钩子）。

    治理三件事：运行前完整性抽检（供应链） / 运行后健康记录（降级依据）
    / 每次调用审计（tool_usage.jsonl）。所有治理钩子吞异常——
    治理层故障绝不影响工具执行本身。
    """
    import time

    started = time.time()
    # 2026-09-20：外部工具（katana/httpx/nuclei…）同样是对目标的真实网络活动，
    # 计入进度心跳；否则心跳会把"工具在跑"显示成"尚未发出请求"。
    try:
        from vulnclaw.core.utils import mark_network_activity

        mark_network_activity()
    except Exception:  # noqa: BLE001 - 打点失败绝不影响工具执行
        pass
    gov = None
    try:
        from vulnclaw.core.tool_governance import get_governance

        gov = get_governance()
        gov.pre_run(name)
    except Exception:  # noqa: BLE001
        gov = None

    ok = False
    error = ""
    try:
        result = await _run_tool_impl(
            name, args=args, timeout=timeout, extra_args=extra_args,
            stdin_text=stdin_text, env=env, **kwargs
        )
        ok = bool(result.get("success"))
        error = str(result.get("error") or "")
        return result
    finally:
        if gov is not None:
            try:
                gov.post_run(
                    name, success=ok,
                    duration_ms=int((time.time() - started) * 1000),
                    error=error,
                )
            except Exception:  # noqa: BLE001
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

    # ===== G5: 危险操作三级分级（read/write/destructive）+ COMPLIANCE_MODE 硬上限 =====
    # write/destructive 在 deny 模式下默认拦截，需对应开关或 DANGEROUS_MODE=allow 放行。
    _op_level = grade_danger_op(name)
    if not is_danger_allowed(_op_level):
        return {
            "success": False,
            "error": (
                f"DangerGuard(G5) 拦截 {_op_level} 级操作: {name} "
                f"（需开启 DANGER_LEVEL_WRITE_ALLOW / DANGER_LEVEL_DESTRUCTIVE_ALLOW 或 DANGEROUS_MODE=allow）"
            ),
            "cmd": name,
            "returncode": -1,
            "guard_denied": True,
        }

    # ===== 2026-10-03 G-04：这里是 run_tool 唯一的"执行前拦截点" =====
    # 修复前该函数对 `compliance` 零命中 ⇒ 即便 DANGER_LEVEL_WRITE_ALLOW=1 + DANGEROUS_MODE=allow
    # （把上面的 G5 分级门打开），COMPLIANCE_MODE 默认 ON 也**完全管不到工具层** ——
    # 合规模式成了"只对 require_approval 调用点生效"的假闸门。
    # 现在补上：write/destructive 级工具在合规模式下必须再过一次 DangerGuard
    # （`require_tool_approval` 会查 danger_guard 的工具画像 + 参数黑名单，
    #   合规 ON ⇒ 一律拒绝，即"用户显式放行分级门也绕不过合规硬上限"）。
    # 为什么**分级门**只对 level != read 生效：read 级工具（recon 的 nmap 端口扫描、EHole、
    # nuclei/katana/httpx…）是**默认档正常扫描能力本身**，对它们整体拦截等于把产品打死；
    # 它们的越界用法由参数黑名单逐条拦（2026-10-05：read 级同样纳入，见下方 `_needs_approval`）。
    _args_text = " ".join([
        *(str(a) for a in (args or [])),
        *(str(a) for a in (extra_args or [])),
    ])
    # 2026-10-05 补：read 级工具**也要**过参数黑名单。
    # 原判据是 `_op_level != "read"` ⇒ `nmap`（level=read、params=(--script,-sC)）的黑名单
    # 在本"唯一执行前拦截点"上**从未被查过**（实测：打桩 `require_tool_approval` 后
    # `run_tool("nmap", ["--script", ...])` 的调用数为 0）⇒ 上面"read 级的越界用法由参数
    # 黑名单逐条拦"这句此前是不成立的。`require_tool_approval` 对"未登记工具 + 未命中参数"
    # 恒返回 True ⇒ 纳入 read 级不会误伤 nuclei/katana 这类纯只读工具。
    _needs_approval = _op_level != "read"
    if not _needs_approval:
        try:
            from vulnclaw.core.danger_guard import resolve_tool_danger_profile

            _prof = resolve_tool_danger_profile(name) or {}
            _needs_approval = any(
                p and p in _args_text for p in (_prof.get("params") or ())
            )
        except Exception as exc:  # noqa: BLE001 - 画像不可用：维持原判据，与 grade_danger_op 同型降级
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
        except ImportError:  # pragma: no cover - danger_guard 缺失不该静默放行危险动作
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
        except Exception as exc:  # noqa: BLE001 - 审批异常按 fail-closed 处理危险动作
            logger.error(f"🚫 [Tool] DangerGuard 审批异常，拒绝执行 {name}: {exc}")
            return {
                "success": False,
                "error": f"DangerGuard 审批异常，fail-closed 拒绝执行 {name}: {exc}",
                "cmd": name,
                "returncode": -1,
                "guard_denied": True,
            }

    # ===== 远程任务委派路由 =====
    # 若 .env 里 REMOTE_TASK_ROUTING 配置了该工具，优先尝试交给远程 AI Agent 执行。
    # 远程 Agent 执行等同于本地执行危险载荷，必须显式过 DangerGuard（默认 deny）。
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

    primary_config = _load_config_file(TOOLS_CONFIG_PATH).get(name)
    if config is None:
        config = await _discover_tool(name)
    if not config:
        # A5.5: 无配置（工具未安装）→ 附降级说明
        return _attach_fallback(name, await asyncio.to_thread(_raw_command, name, args or [], timeout or 60))

    # 解析工具路径（「配置 executable → 注册名」两段回退，见 resolve_configured_tool）
    tool_path = resolve_configured_tool(name, config)
    if not tool_path:
        # A5.5: 工具缺失 → 统一失败构造（记录统计 + 降级说明）
        return _finalize_failure(name, f"未找到工具: {name}")

    # 自动扫描得到的条目在首次调用时补充能力指纹（offload 线程池，不阻塞事件循环）。
    if primary_config is None and "capabilities" not in config:
        capabilities = await asyncio.to_thread(_probe_capabilities, tool_path)
        if capabilities is None:
            return _attach_fallback(
                name,
                await asyncio.to_thread(
                    _raw_command, name, (args or []) + (extra_args or []), timeout or 60
                ),
            )
        config["capabilities"] = capabilities
        config["output_format"] = "json" if capabilities["json"] else "text"
        config["output_file"] = capabilities["output_file"]
        auto_tools = _load_config_file(TOOLS_AUTO_CONFIG_PATH)
        auto_tools[name] = config
        _write_auto_config(auto_tools)
        _CONFIG_CACHE.pop(str(TOOLS_AUTO_CONFIG_PATH), None)

    # 合并参数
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

    # 构建命令
    cmd = _build_command(tool_path, args)
    cmd_str = " ".join(cmd)

    logger.debug(f"🔧 [Tool] {name}: {cmd_str}")

    try:
        try:
            returncode, stdout_text, stderr_text = await sandbox_run(
                cmd, timeout, stdin_text, level=_op_level, env=env)
        except asyncio.TimeoutError:
            logger.warning(f"⏰ [Tool] {name} 超时 ({timeout}s)")
            return _finalize_failure(name, f"Timeout after {timeout}s", -1, cmd_str)

        # ⚠️ 2026-10-09 修缺陷 C（Medium）：原先截断是**静默**的 ——
        #   消费者拿到 5000 字符残片，无法区分「工具只输出了这么多」和
        #   「被我们砍了」；而 `output_file` 默认又是 False（:219）
        #   ⇒ 完整输出既不进 stdout（被砍）也不落文件（没开）⇒ **彻底丢失**。
        #   加截断标记后至少可识别（落盘与否是另一项独立决策）。
        result = {
            "success": returncode == 0,
            "returncode": returncode,
            "cmd": cmd_str,
            "output": None,
            "output_file": None
        }
        # 截断 + 标记（抽成独立函数以便**行为测试**直接调用 ——
        # 若内联在此，测试只能做源码文本匹配，而文本匹配拦不住"删字段"这类变异）
        result.update(_truncate_with_marks(stdout_text, stderr_text))
        # A5.5: 统一记录调用结果；失败时附降级路径
        record_tool_result(name, result["success"])
        if not result["success"]:
            _attach_fallback(name, result)

        # 解析输出
        if output_format == "json" and stdout_text.strip():
            try:
                # 支持多行 JSON（每行一个 JSON 对象）
                if "\n" in stdout_text.strip():
                    result["output"] = [json.loads(line) for line in stdout_text.strip().split("\n") if line.strip()]
                else:
                    result["output"] = json.loads(stdout_text)
            except json.JSONDecodeError:
                logger.debug(f"⚠️ [Tool] {name} JSON 解析失败，按文本处理")
                result["output"] = stdout_text

        elif output_format == "text":
            result["output"] = stdout_text

        # 如果输出文件模式，尝试从 stderr 或命令行提取文件路径
        if output_file_enabled and not result["success"]:
            # 某些工具会把输出文件路径打印到 stderr
            file_match = re.search(r'[A-Za-z]:\\.+\.(json|txt|log)', stderr_text)
            if file_match:
                result["output_file"] = file_match.group(0)

        return result

    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.error(f"❌ [Tool] {name} 执行失败: {e}")
        return _finalize_failure(name, str(e), cmd=cmd_str)


def list_tools() -> List[str]:
    """列出所有已注册的工具"""
    tools = dict(_load_config_file(TOOLS_CONFIG_PATH))
    tools.update(_load_config_file(TOOLS_AUTO_CONFIG_PATH))
    return list(tools.keys())


discover_auto_tools()
