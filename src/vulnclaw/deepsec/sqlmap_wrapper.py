# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 3 模块 3：SQLMap 封装器。

封装 SQLMap CLI，提供异步 API：
- extract_data: 自动提取数据库信息（banner/当前库/所有库/表/列/数据）
- generate_poc: 生成 SQLMap 命令行 POC

安全约束（2026-10-03 起以代码为准）：
  - **验证类**动作（confirm / check_waf / generate_poc）默认可用 —— 它们只复核
    "注入点是否存在" 与 WAF 指纹，不读业务数据、不改变目标状态；
  - **数据提取类**动作（extract_data / extract / enumerate_columns / _extract_via_cli）
    必须过 `core/danger_guard`（`db_data_extraction`）+ `http_client.url_in_scope`
    两道闸门，默认 COMPLIANCE_MODE=ON 时**一律拒绝**（见 `_gate_data_extraction`）。
    此前这些入口直连子进程、**不过任何闸门**（调用方的 `sqli_sqlmap_confirm` /
    `sqli_sqlmap_extract` 是功能开关，不是安全闸门）。
"""
import asyncio
import json
import os
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

import aiohttp

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import PROJECT_CACHE_DIR, settings
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout
from urllib.parse import urlparse


def _invoke(tool_path: str) -> List[str]:
    """构造调用命令：.py 脚本用 python 解释器，否则直接可执行。

    get_tool_path 现在会把目录型 Python 工具（如 thirdparty/sqlmap/sqlmap.py）
    解析为脚本路径；Windows 下直接 exec .py 会失败，必须前置 python。
    """
    if tool_path and str(tool_path).endswith(".py"):
        return [sys.executable, tool_path]
    return [tool_path] if tool_path else []


def _subprocess_env():
    """给 sqlmap 子进程准备 env：把 HOME/LOCALAPPDATA 钉到 `_runtime_cache/tmp/sqlmap_home`。

    2026-10-30 提取为共享 helper（此前只在 `_extract_via_cli` 内联）：
    sqlmap 的 home 在 Windows 解析为 %LOCALAPPDATA%\\sqlmap
    （thirdparty/sqlmap/lib/core/common.py:1612-1622），不可建时
    `_createHomeDirectories`（thirdparty/sqlmap/lib/core/option.py:1727）
    回退 `tempfile.mkdtemp(prefix="sqlmaphistory"/"sqlmapoutput")` **落在 cwd**
    => 仓库根被撒随机空目录。实测根目录出现 60 个（30 sqlmaphistory* +
    30 sqlmapoutput*），由本文件里**其余未设 env 的 subprocess 入口**所产
    —— 只保护 `_extract_via_cli` 一个是不够的。
    失败返回 None（调用方按原 env 跑，不阻断功能）。
    """
    try:
        _home_abs = os.path.abspath(os.path.join(PROJECT_CACHE_DIR, "tmp", "sqlmap_home"))
        os.makedirs(_home_abs, exist_ok=True)
        _sub_env = dict(os.environ)
        for _k in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA"):
            _sub_env[_k] = _home_abs
        return _sub_env
    except Exception:  # noqa: BLE001 - home Failure in preparation does not block the call
        return None


class SqlmapDataExtractionBlocked(RuntimeError):
    """数据提取类动作被合规模式 / scope 门 / 危险门卫拒绝（G-03，fail-closed）。"""


# Data extraction action list (closed at `_gate_data_extraction`; **Any new extraction entry must be registered here**).
SQLMAP_DATA_EXTRACTION_ACTIONS = (
    "extract_data",
    "extract",
    "enumerate_columns",
    "_extract_via_cli",
)


def _gate_data_extraction(action: str, url: str = "") -> None:
    """数据提取类动作的**唯一闸门**（G-03，fail-closed：不放行 ⇒ 抛异常，绝不静默继续）。

    为什么要这道门（历史缺陷）：这些入口直接起 sqlmap 子进程
    （命令行含 `--banner --current-db --current-user --dbs --tables --columns --dump`），
    **既不过 `http_client.url_in_scope`（scope 门）也不过 `tool_registry.run_tool`（工具门）**
    ⇒ COMPLIANCE_MODE=ON 也完全拦不住拖库。而调用方 `phases_executor._maybe_sqlmap_confirm`
    里的 `sqli_sqlmap_confirm` / `sqli_sqlmap_extract` 开关是**功能开关**（"要不要做这一步"），
    不是安全闸门，不能当合规依据。

    两道判定（都缺一不可）：
      1. `url_in_scope`（ALLOWED_SCOPE 配置了就必须命中；未配置 = 未启用对外扫描，保持放行）
      2. `guard.require_approval("db_data_extraction")` —— COMPLIANCE_MODE 默认 ON ⇒ 硬拒绝
         （即使 DANGEROUS_MODE=allow / DANGEROUS_ALLOW 也绕不过，与 require_approval 一致）

    **边界（不要越界扩大）**：`confirm` / `check_waf` / `generate_poc` **不**走这道门 ——
    它们只复核注入点是否存在，既不读业务数据也不改目标状态，是 SQLi 检测链的正常组成部分。
    """
    if action not in SQLMAP_DATA_EXTRACTION_ACTIONS:
        raise ValueError(f"未登记的数据提取动作: {action}（请先登记到 SQLMAP_DATA_EXTRACTION_ACTIONS）")
    detail = f"action={action} url={url}"[:200]
    try:
        from vulnclaw.core.danger_guard import guard
    except Exception as exc:  # noqa: BLE001 - Gatekeeper unavailable ⇒ fail-closed (never silently allow dragging libraries)
        raise SqlmapDataExtractionBlocked(
            f"danger_guard 不可用，拒绝数据提取（fail-closed）: {exc}"
        ) from exc
    try:
        from vulnclaw.core.http_client import url_in_scope

        _in_scope = bool(url_in_scope(url))
    except Exception as exc:  # noqa: BLE001 - Scope judgment exception fails closed (do not guess)
        raise SqlmapDataExtractionBlocked(
            f"scope 判定失败，拒绝数据提取（fail-closed）: {exc}"
        ) from exc
    if not _in_scope:
        raise SqlmapDataExtractionBlocked(
            f"目标不在 ALLOWED_SCOPE 内，拒绝数据提取: {url}"
        )
    if not guard.require_approval("db_data_extraction", detail):
        raise SqlmapDataExtractionBlocked(
            f"数据提取类动作被拒绝（COMPLIANCE_MODE 默认开启）: {detail}。"
            "如确需在授权目标上执行，显式设 COMPLIANCE_MODE=0 并自行承担合规责任。"
        )


# ============================================================
# ============================================================
class SQLMapAPIClient:
    """sqlmapapi REST 客户端。

    交互流程（官方 sqlmapapi）：
        GET  /task/new            → {"taskid": "..."}
        POST /scan/<taskid>/start  ← JSON options {"url": ..., "level": 3, ...}
        GET  /scan/<taskid>/status → {"status": "running"|"terminated"}
        GET  /scan/<taskid>/data   → {"data": [...], "success": true}
        GET  /task/<taskid>/delete → 清理任务
    """

    def __init__(self, base_url: str = None, timeout: int = 30, poll_interval: float = 0.5):
        self.base_url = (base_url or settings.sqlmap_api_url).rstrip("/")
        self.timeout = timeout
        self.poll_interval = poll_interval

    async def _session(self):
        from vulnclaw.core.utils import get_shared_session

        return await get_shared_session()

    async def is_alive(self) -> bool:
        """探测 API 服务是否可用（顺带回收探测创建的任务）。"""
        try:
            session = await self._session()
            async with session.get(
                f"{self.base_url}/task/new",
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                if resp.status != 200:
                    return False
                data = await resp.json(content_type=None)
                taskid = data.get("taskid")
                if taskid:
                    await self.delete(taskid)
                return bool(data.get("success"))
        except Exception:  # noqa: BLE001
            return False

    async def new_task(self) -> Optional[str]:
        session = await self._session()
        async with session.get(
            f"{self.base_url}/task/new",
            timeout=aiohttp.ClientTimeout(total=10),
        ) as resp:
            data = await resp.json(content_type=None)
            return data.get("taskid")

    async def start_scan(self, taskid: str, options: Dict) -> bool:
        session = await self._session()
        async with session.post(
            f"{self.base_url}/scan/{taskid}/start",
            json=options,
            timeout=aiohttp.ClientTimeout(total=20),
        ) as resp:
            data = await resp.json(content_type=None)
            return bool(data.get("success"))

    async def scan_status(self, taskid: str) -> Dict:
        session = await self._session()
        async with session.get(
            f"{self.base_url}/scan/{taskid}/status",
            timeout=aiohttp.ClientTimeout(total=10),
        ) as resp:
            return await resp.json(content_type=None)

    async def scan_data(self, taskid: str) -> Dict:
        session = await self._session()
        async with session.get(
            f"{self.base_url}/scan/{taskid}/data",
            timeout=aiohttp.ClientTimeout(total=20),
        ) as resp:
            return await resp.json(content_type=None)

    async def scan_log(self, taskid: str) -> List[str]:
        """GET /scan/<taskid>/log —— 取 sqlmap 的 logs 表文本。

        sqlmap 的**肯定式"干净"结论只落在 logs 表**（data 表只有 TECHNIQUES 结构化
        命中行）："parameter 'x' does not seem to be injectable"（WARNING）与
        "all tested parameters do not appear to be injectable."（CRITICAL）。
        任务在 run_with_status 的 finally 里会被 delete => 必须在删之前取。
        """
        try:
            session = await self._session()
            async with session.get(
                f"{self.base_url}/scan/{taskid}/log",
                timeout=aiohttp.ClientTimeout(total=20),
            ) as resp:
                payload = await resp.json(content_type=None)
        except Exception:  # noqa: BLE001 - 取日志失败不影响主结论
            audit_suppressed()
            return []
        if not isinstance(payload, dict) or payload.get("success") is False:
            return []
        out: List[str] = []
        for item in payload.get("log") or []:
            msg = item.get("message") if isinstance(item, dict) else item
            if isinstance(msg, str) and msg.strip():
                out.append(msg.strip())
        return out

    async def stop_scan(self, taskid: str) -> None:
        try:
            session = await self._session()
            await session.get(
                f"{self.base_url}/scan/{taskid}/stop",
                timeout=aiohttp.ClientTimeout(total=5),
            )
        except Exception:  # noqa: BLE001
            audit_suppressed()

    async def delete(self, taskid: str) -> None:
        """P4-4: 扫描结束后清理任务，避免服务端堆积。"""
        try:
            session = await self._session()
            await session.get(
                f"{self.base_url}/task/{taskid}/delete",
                timeout=aiohttp.ClientTimeout(total=5),
            )
        except Exception:  # noqa: BLE001
            audit_suppressed()

    async def run_with_status(
        self, url: str, options: Dict, timeout: int = 300
    ) -> tuple:
        """完整一次检测，并**显式区分「执行了没」**：返回 (data, status)。

        2026-11-19 为什么必须分两半：`run()` 的三条失败路径（new_task 空 / start_scan 假 /
        scan_data 空）都 `return {}`，与"跑完了但没有注入"**返回值一模一样**。
        工具优先接线时若把这种 `{}` 当成"干净"，就是假阴性来源（本项目已踩过两次）。

        status 契约：{"executed": bool, "reason": "no_task|start_failed|timeout|no_data|"}。
        `executed=True` ⇒ data 是**真的结论**（可以据此说"没有注入"）；
        `executed=False` ⇒ 调用方必须当成"未知"，退回自研兜底。
        """
        taskid = await self.new_task()
        if not taskid:
            return {}, {"executed": False, "reason": "no_task"}
        try:
            payload = dict(options)
            payload.setdefault("url", url)
            if not await self.start_scan(taskid, payload):
                return {}, {"executed": False, "reason": "start_failed"}
            deadline = time.time() + timeout
            finished = False
            while time.time() < deadline:
                await asyncio.sleep(self.poll_interval)
                status = await self.scan_status(taskid)
                if str(status.get("status", "")).lower() in ("terminated", "not running"):
                    finished = True
                    break
            if not finished:
                return {}, {"executed": False, "reason": "timeout"}
            data = await self.scan_data(taskid)
            if not isinstance(data, dict) or not data:
                return {}, {"executed": False, "reason": "no_data"}
            # 肯定式"干净"结论只在 sqlmap 的 logs 表（/scan/<id>/log），data 表没有 =>
            # 在 finally 删 task **之前**取回来挂到 data 上（判据层据此判 clean）。
            try:
                _logs = await self.scan_log(taskid)
            except Exception:  # noqa: BLE001 - 取日志失败不影响主结论
                _logs = []
            if _logs:
                data = dict(data)
                data["_logs"] = _logs
            return data, {"executed": True, "reason": ""}
        finally:
            await self.delete(taskid)

    async def run(self, url: str, options: Dict, timeout: int = 300) -> Dict:
        """完整一次检测（保留旧签名）：内部委托 run_with_status，只返回 data。"""
        data, _status = await self.run_with_status(url, options, timeout)
        return data


class SQLMapAPIDaemon:
    """P4-4: sqlmapapi 守护进程管理（启动 / 探测 / 停止）。

    启动时执行: sqlmapapi -s -H 127.0.0.1 -p 8775
    不可用（未安装 / 启动失败）时自动回退 CLI 模式，不影响扫描主流程。
    """

    _process = None
    _ready = False

    @classmethod
    def _host_port(cls) -> tuple:
        parsed = urlparse(settings.sqlmap_api_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8775
        return host, port

    @classmethod
    async def ensure_running(cls) -> bool:
        """确保 API 服务可用；不可用时返回 False（调用方回退 CLI）。"""
        client = SQLMapAPIClient()
        if await client.is_alive():
            cls._ready = True
            logger.info(f"💉 [SQLMap] API 服务已在运行: {settings.sqlmap_api_url}")
            return True
        if not settings.sqlmap_api_autostart:
            logger.info("💉 [SQLMap] API 自动启动已关闭（SQLMAP_API_AUTOSTART=false）")
            return False

        host, port = cls._host_port()
        sqlmapapi = get_tool_path("sqlmapapi") or "sqlmapapi"
        try:
            inv = _invoke(sqlmapapi) or ["sqlmapapi"]
            cls._process = await asyncio.create_subprocess_exec(
                *inv,
                "-s",
                "-H",
                host,
                "-p",
                str(port),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                **({"env": _subprocess_env()} or {}),
            )
        except (FileNotFoundError, OSError) as exc:
            logger.info(f"💉 [SQLMap] sqlmapapi 不可用，回退 CLI 模式: {exc}")
            return False

        for _ in range(settings.sqlmap_poll_max):
            await asyncio.sleep(0.5)
            if cls._process.returncode is not None:
                logger.warning("💉 [SQLMap] sqlmapapi 进程退出，回退 CLI 模式")
                cls._process = None
                return False
            if await client.is_alive():
                cls._ready = True
                logger.info(f"💉 [SQLMap] API 服务已启动: {settings.sqlmap_api_url}")
                return True

        logger.warning("💉 [SQLMap] API 服务启动超时，回退 CLI 模式")
        await cls.stop()
        return False

    @classmethod
    async def stop(cls) -> None:
        """停止守护进程（扫描结束时调用）。"""
        cls._ready = False
        if cls._process is not None and cls._process.returncode is None:
            try:
                cls._process.terminate()
            except ProcessLookupError:
                audit_suppressed()
            try:
                await asyncio.wait_for(cls._process.wait(), timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    cls._process.kill()
                except Exception:  # noqa: BLE001
                    audit_suppressed()
            logger.info("💉 [SQLMap] API 服务已停止")
        cls._process = None


# R140: confirm 判据 V2（行级肯定式扫描）——旧裸子串判据把 sqlmap 否定式结论当确认:
#   旧判据命中面: "...do not appear to be injectable"（ERROR 收尾句, 18941 审计实测）+
#   "no parameter appears to be injectable via XPath/HQL/LDAP/NoSQL/SSTI"（5 类扩展注入否定式,
#   thirdparty/sqlmap/lib/techniques/*/inject.py 实测 5 处）——R138 报告 6 条 XPath sqlmap_confirmed
#   误报族即源于后者。V2 改为行级肯定式: 只认 is vulnerable / identified the following
#   injection point / is injectable, 且该行不带否定前缀（no parameter / not appear / does not
#   seem / might not / not be injectable）。判据面与 sqli_tool_first.INJECTABLE_HINTS 对齐。
def _line_confirms_injection(out: str) -> bool:
    """R140 V2: sqlmap 输出行级肯定式确认判定（排除否定式结论行）。"""
    for raw_line in str(out or "").lower().splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "is vulnerable" in line or "identified the following injection point" in line:
            if ("not" not in line) and ("no parameter" not in line):
                return True
        if "injectable" in line:
            if (
                "no parameter" in line
                or "not appear" in line
                or "not be injectable" in line
                or "does not seem" in line
                or "might not" in line
                or "is not injectable" in line
            ):
                continue
            if "is injectable" in line:
                return True
    return False

class SQLMapWrapper:
    """SQLMap CLI 异步封装器。"""

    def __init__(
        self,
        target: str,
        session=None,
        timeout: int = 300,
        level: int = 3,
        risk: int = 2,
    ):
        """初始化 SQLMap 封装器。

        Args:
            target: 目标 URL。
            session: HTTP 会话（用于提取 Cookie）。
            timeout: 单次 SQLMap 调用超时（秒）。
            level: SQLMap --level（1-5，越高检测越全面）。
            risk: SQLMap --risk（1-3，越高 payload 越危险）。
        """
        self.target = target
        self.session = session
        self.timeout = timeout
        self.level = level
        self.risk = risk
        self._sqlmap_path: Optional[str] = None
        self._output_dir = tempfile.mkdtemp(prefix="sqlmap_")
        self._cleaned = False

    def cleanup(self) -> None:
        """删除本实例的临时目录（幂等）。

        2026-10-03 新增：`ignore_errors=True` 会把"被残留进程占用导致删不掉"
        完全隐藏，故这里在删不掉时告警。
        """
        if self._cleaned or not self._output_dir:
            return
        self._cleaned = True
        import shutil
        if os.path.isdir(self._output_dir):
            shutil.rmtree(self._output_dir, ignore_errors=True)
            if os.path.isdir(self._output_dir):
                logger.warning(
                    f"⚠️ [SQLMap] 临时目录删除不完整（可能有残留 sqlmap 进程占用）: "
                    f"{self._output_dir}"
                )

    def __del__(self):
        """兜底清理：即使调用方忘了显式 cleanup（含异常路径/未用 CLI 的入口）。"""
        try:
            self.cleanup()
        except Exception:  # noqa: BLE001 - Must not throw in __del__
            pass

    def _get_sqlmap_path(self) -> str:
        """获取 sqlmap 可执行文件路径。"""
        if self._sqlmap_path:
            return self._sqlmap_path
        path = get_tool_path("sqlmap") or "sqlmap"
        self._sqlmap_path = path
        return path

    def _get_cookie(self) -> str:
        """从 session 提取 Cookie。"""
        if self.session and hasattr(self.session, "cookies"):
            return "; ".join(
                f"{k}={v}" for k, v in self.session.cookies.items()
            )
        return ""

    @property
    def _api_enabled(self) -> bool:
        """P4-4: sqlmapapi 守护进程是否就绪（就绪则走 REST，否则 CLI）。"""
        return bool(getattr(SQLMapAPIDaemon, "_ready", False))

    # ============================================================
    # ============================================================
    #
    _WAF_TAMPER_MAP: Dict[str, List[str]] = {
        "cloudflare": ["space2comment", "randomcase", "charencode"],
        "akamai": ["space2comment", "randomcase", "between"],
        "safedog": ["space2comment", "versionedmorekeywords", "charencode"],
        "aliyun_waf": ["space2comment", "randomcase", "charencode"],
        "tencent_waf": ["space2comment", "randomcase", "charencode"],
        "modsecurity": ["space2comment", "versionedkeywords", "randomcase"],
        "baota": ["space2comment", "randomcase", "charencode"],
        "aws_waf": ["space2comment", "randomcase", "charencode"],
        "gcp_waf": ["space2comment", "randomcase"],
    }
    _DEFAULT_TAMPERS: List[str] = ["space2comment", "randomcase"]

    @staticmethod
    def tamper_dir() -> str:
        """本地 tamper 脚本目录（不存在返回空串）。"""
        try:
            from pathlib import Path as _P
            base = _P(__file__).resolve().parents[3] / "thirdparty" / "sqlmap" / "tamper"
            return str(base) if base.is_dir() else ""
        except Exception:  # noqa: BLE001
            return ""

    @classmethod
    def available_tampers(cls) -> List[str]:
        """列出本地**真实存在**的 tamper 脚本名。

        这步校验很关键：tamper 名写错时 sqlmap 会**直接报错退出**（不是忽略未知项），
        那就把"想增强检测"变成了"检测直接没了"。所以只传存在的名字。
        """
        d = cls.tamper_dir()
        if not d:
            return []
        try:
            from pathlib import Path as _P
            return sorted(p.stem for p in _P(d).glob("*.py") if p.stem != "__init__")
        except Exception:  # noqa: BLE001
            return []

    @classmethod
    def pick_tampers(cls, waf_type: str = "") -> List[str]:
        """按 WAF 类型挑选 tamper 组合（**只返回本地真实存在的脚本名**）。"""
        avail = set(cls.available_tampers())
        if not avail:
            return []
        names = cls._WAF_TAMPER_MAP.get(str(waf_type or "").lower(), cls._DEFAULT_TAMPERS)
        picked = [n for n in names if n in avail]
        if picked and waf_type:
            logger.info(f"💉 [SQLMap] WAF={waf_type} → 启用 tamper: {','.join(picked)}")
        return picked

    async def extract_data(
        self,
        url: str,
        parameter: str,
        data: str = None,
        method: str = "GET",
        dbms: str = "",
        use_auto_tamper: bool = True,
        technique: str = "",
        threads: int = 0,
    ) -> Dict:
        """执行 SQLMap 数据提取（P4-4: 优先 sqlmapapi 守护进程，失败回退 CLI）。

        Returns:
            结构化结果字典（API 模式额外附带 raw 原始响应）。
        """
        _gate_data_extraction("extract_data", url)
        cookie = self._get_cookie()
        # The latter must be explicitly allowed in the blacklist of `core/danger_guard` (blind spots have been filled this round).
        _extra: Dict[str, Any] = {}
        if dbms:
            _extra["dbms"] = str(dbms).strip().lower()
            logger.info(f"💉 [SQLMap] 按 recon 指纹限定 DBMS={_extra['dbms']}（减少方言猜测）")
        if technique:
            _extra["technique"] = str(technique).upper()
        if threads and int(threads) > 0:
            _extra["threads"] = int(threads)
        if use_auto_tamper:
            # Pure syntax obfuscation tamper (local existence has been verified, wrong name will cause sqlmap to fail directly).
            try:
                _waf = (await self.check_waf(url)) or {}
                _wt = str(_waf.get("waf_type") or "") if _waf.get("has_waf") else ""
                _tp = self.pick_tampers(_wt)
                if _tp:
                    _extra["tamper"] = ",".join(_tp)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"💉 [SQLMap] tamper 自动选型跳过（不影响扫描）: {exc}")
        if self._api_enabled:
            options: Dict[str, Any] = {
                "level": self.level,
                "risk": self.risk,
                "getBanner": True,
                "getCurrentDb": True,
                "getCurrentUser": True,
                "getDbs": True,
                "getTables": True,
                "getColumns": True,
                "dump": True,
            }
            options.update(_extra)
            if parameter:
                options["testParameter"] = parameter
            if method == "POST" and data:
                options["data"] = data
            if cookie:
                options["cookie"] = cookie
            try:
                started = time.time()
                payload = await SQLMapAPIClient().run(url, options, timeout=self.timeout)
                if payload:
                    result = self._parse_api_results(payload)
                    logger.info(
                        f"💉 [SQLMap] API 模式完成: {url} 耗时 {time.time() - started:.2f}s"
                    )
                    return result
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"💉 [SQLMap] API 模式失败，回退 CLI: {exc}")

        return await self._extract_via_cli(url, parameter, data, method, cookie, extra=_extra)

    def _parse_api_results(self, payload: Dict) -> Dict:
        """P4-4: 解析 sqlmapapi /scan/<taskid>/data 的结构化结果。

        sqlmapapi 返回 data 列表，每项形如 {"type": int, "value": ...}，
        type 依次对应 banner / current-db / current-user / dbs / tables / columns / dump。
        """
        result: Dict[str, Any] = {
            "banner": "",
            "current_db": "",
            "current_user": "",
            "databases": [],
            "tables": {},
            "columns": {},
            "dump": {},
            "raw": payload,
        }
        for item in (payload or {}).get("data") or []:
            if not isinstance(item, dict):
                continue
            typ = item.get("type")
            value = item.get("value")
            if typ == 1 and value:
                result["banner"] = value if isinstance(value, str) else str(value)
            elif typ == 2 and value:
                result["current_db"] = value if isinstance(value, str) else str(value)
            elif typ == 3 and value:
                result["current_user"] = value if isinstance(value, str) else str(value)
            elif typ == 4 and value:
                result["databases"] = (
                    list(value) if isinstance(value, (list, dict)) else [value]
                )
            elif typ == 5 and isinstance(value, dict):
                result["tables"] = value
            elif typ == 6 and isinstance(value, dict):
                result["columns"] = value
            elif typ == 7 and isinstance(value, dict):
                result["dump"] = value
            elif typ == 0 and isinstance(value, list) and not result["databases"]:
                result["databases"] = value
        return result

    async def _extract_via_cli(
        self,
        url: str,
        parameter: str,
        data: str = None,
        method: str = "GET",
        cookie: str = "",
        extra: Dict[str, Any] = None,
    ) -> Dict:
        """CLI 模式（sqlmapapi 不可用时的回退路径）。

        ``extra``：与 API 模式同语义的**收敛型**参数（dbms / technique / threads / tamper）。
        回退路径不应比主路径弱 —— 否则"sqlmapapi 没起来"会静默降低检测能力。
        """
        _gate_data_extraction("_extract_via_cli", url)
        sqlmap = self._get_sqlmap_path()
        cookie = cookie or self._get_cookie()
        output_file = os.path.join(self._output_dir, "result.json")

        cmd = _invoke(sqlmap) + [
            "-u", url,
            "--level", str(self.level),
            "--risk", str(self.risk),
            "--batch",
            "--output-dir", self._output_dir,
            # 2026-11-18 实扫（rest.vulnweb.com 在跑时）：sqlmap 会在**当前工作目录**建
            # `sqlmapdlp<rand>` 临时目录（本轮实测在仓库根留下 sqlmapdlptmaug4916，
            # 直接把 tests/test_layout_guard.py::test_root_is_clean 打红）。
            # --tmpdir 把它钉进隔离目录，别让扫描往仓库根拉屎。
            "--tmpdir", self._output_dir,
            "--results", output_file,
        ]
        for _k, _flag in (("dbms", "--dbms"), ("technique", "--technique"),
                          ("threads", "--threads"), ("tamper", "--tamper")):
            _v = (extra or {}).get(_k)
            if _v not in (None, "", 0):
                cmd.extend([_flag, str(_v)])

        if parameter:
            cmd.extend(["-p", parameter])
        if method == "POST" and data:
            cmd.extend(["--data", data])
        if cookie:
            cmd.extend(["--cookie", cookie])

        cmd.extend([
            "--banner",
            "--current-db",
            "--current-user",
            "--dbs",
            "--tables",
            "--columns",
            "--dump",
        ])

        logger.info(f"💉 [SQLMap] CLI 模式开始提取: {url} param={parameter}")

        # Redirect reason for home in `_subprocess_env`'s docstring (accident on 2026-10-18:)
        _sub_env = _subprocess_env()
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **({"env": _sub_env} if _sub_env else {}),
            )
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout
            )

            if process.returncode != 0:
                logger.warning(
                    f"⚠️ [SQLMap] 退出码={process.returncode}: {stderr.decode().strip()[:200]}"
                )

            return self._parse_results(output_file, stdout.decode())

        except asyncio.TimeoutError:
            logger.error(f"❌ [SQLMap] 超时 ({self.timeout}s)")
            # 2026-10-03: wait_for timeout does not kill child process ⇒ sqlmap continues to drag the database and occupy
            # Temporary directory ⇒ rmtree fails silently, directory leakage, and process becomes an orphan.
            await kill_subprocess_on_timeout(process)
            return {"error": "timeout", "banner": "", "databases": []}
        except asyncio.CancelledError:
            await kill_subprocess_on_timeout(process)
            raise
        except FileNotFoundError:
            raise RuntimeError("sqlmap 未安装")
        finally:
            self.cleanup()

    def _parse_results(self, output_file: str, stdout: str) -> Dict:
        """解析 SQLMap 输出。

        Args:
            output_file: SQLMap --results 输出的 JSON 文件。
            stdout: SQLMap stdout 输出。

        Returns:
            结构化提取结果。
        """
        result: Dict[str, Any] = {
            "banner": "",
            "current_db": "",
            "current_user": "",
            "databases": [],
            "tables": {},
            "columns": {},
            "dump": {},
        }

        for line in stdout.splitlines():
            line = line.strip()
            if "banner:" in line.lower():
                result["banner"] = line.split(":", 1)[1].strip()
            elif "current database:" in line.lower():
                result["current_db"] = line.split(":", 1)[1].strip()
            elif "current user:" in line.lower():
                result["current_user"] = line.split(":", 1)[1].strip()
            elif "available databases" in line.lower():
                # Otherwise, collect lines like "[*] db1" / "[x] db2" / 2-3 spaces indentation + name.
                _dbs: list[str] = []
                _, _, _inline = line.partition(":")
                if _inline.strip():
                    _dbs = [d.strip() for d in _inline.split(",") if d.strip()]
                else:
                    _lines = stdout.splitlines()
                    _idx = next(
                        (i for i, l in enumerate(_lines) if l.strip() == line),  # noqa: E741 - Continue to use existing variable names
                        -1,
                    )
                    for _nxt in _lines[_idx + 1:]:
                        _raw = _nxt
                        _s = _raw.strip()
                        if not _s or "available databases" in _s.lower():
                            continue
                        if _s.startswith(("[*] ", "[x] ")):
                            _dbs.append(_s.split("]", 1)[1].strip())
                        elif (
                            len(_raw) - len(_raw.lstrip()) in (2, 3)
                            and not _s.startswith("[")
                        ):
                            _dbs.append(_s)
                        else:
                            break
                if _dbs:
                    _seen = set(result["databases"])
                    for _d in _dbs:
                        if _d not in _seen:
                            _seen.add(_d)
                            result["databases"].append(_d)

        raw = None
        if os.path.exists(output_file):
            try:
                raw = json.loads(open(output_file, "r", encoding="utf-8").read())
                result["raw"] = raw
            except (json.JSONDecodeError, OSError):
                raw = None
                audit_suppressed()

        if isinstance(raw, dict):
            try:
                _items = raw.get("data") if isinstance(raw.get("data"), list) else None
                if _items:
                    for _item in _items:
                        _value = _item.get("value") if isinstance(_item, dict) else None
                        if not isinstance(_value, dict):
                            continue
                        if not result["banner"] and _value.get("banner"):
                            result["banner"] = str(_value["banner"])
                        _db = _value.get("current_db") or _value.get("db")
                        if not result["current_db"] and _db:
                            result["current_db"] = str(_db)
                        _user = _value.get("current_user") or _value.get("user")
                        if not result["current_user"] and _user:
                            result["current_user"] = str(_user)
                        _dbs = _value.get("databases")
                        if isinstance(_dbs, dict):
                            _dbs = list(_dbs)
                        if isinstance(_dbs, list):
                            for _d in _dbs:
                                if (
                                    isinstance(_d, str)
                                    and _d
                                    and _d not in result["databases"]
                                ):
                                    result["databases"].append(_d)
                        if not result["tables"] and isinstance(_value.get("tables"), dict):
                            result["tables"] = _value["tables"]
                        if not result["columns"] and isinstance(_value.get("columns"), dict):
                            result["columns"] = _value["columns"]
                        if not result["dump"]:
                            _dump = _value.get("dump")
                            if isinstance(_dump, list):
                                result["dump"] = _dump[:5]
                            elif isinstance(_dump, dict) and _dump:
                                result["dump"] = _dump
                            elif isinstance(_value.get("entries"), list):
                                result["dump"] = _value["entries"][:5]
                else:
                    for _dbname, _meta in raw.items():
                        if not isinstance(_dbname, str) or not isinstance(_meta, dict):
                            continue
                        if "tables" not in _meta and "entries" not in _meta:
                            continue
                        if _dbname not in result["databases"]:
                            result["databases"].append(_dbname)
                        if not result["tables"] and isinstance(_meta.get("tables"), dict):
                            result["tables"] = _meta["tables"]
                        for _tb, _tmeta in (_meta.get("tables") or {}).items():
                            if (
                                isinstance(_tmeta, dict)
                                and isinstance(_tmeta.get("entries"), list)
                            ):
                                result["dump"][_tb] = _tmeta["entries"][:5]
            except Exception:  # noqa: BLE001
                audit_suppressed()

        return result

    def generate_poc(self, finding: Dict) -> str:
        """生成 SQLMap 命令行 POC（不实际执行）。

        Args:
            finding: 漏洞字典。

        Returns:
            SQLMap 命令行字符串。
        """
        url = finding.get("url", self.target)
        parameter = finding.get("parameter", "")
        cookie = self._get_cookie()

        cmd_parts = [
            "sqlmap",
            "-u", f'"{url}"',
            "--level", str(self.level),
            "--risk", str(self.risk),
            "--batch",
        ]

        if parameter:
            cmd_parts.extend(["-p", parameter])
        if cookie:
            cmd_parts.extend(["--cookie", f'"{cookie}"'])

        cmd_parts.extend(["--banner", "--current-db", "--dbs", "--tables", "--dump"])

        poc = " ".join(cmd_parts)
        logger.info(f"📝 [SQLMap] POC 生成: {poc[:100]}...")
        return poc

    async def check_waf(self, url: str) -> Dict:
        """检测目标是否有 WAF。

        Args:
            url: 目标 URL。

        Returns:
            {"has_waf": bool, "waf_type": str}
        """
        import re as _re

        sqlmap = self._get_sqlmap_path()
        cmd = _invoke(sqlmap) + ["-u", url, "--batch", "--identify-waf"]

        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **({"env": _subprocess_env()} or {}),
            )
            stdout, _ = await asyncio.wait_for(
                process.communicate(), timeout=60
            )
            output = stdout.decode()
            has_waf = "is behind" in output.lower() or "WAF" in output
            waf_type = ""
            if has_waf:
                _waf_kws = (
                    ("cloudflare", "cloudflare"),
                    ("akamai", "akamai"),
                    ("modsecurity", "modsecurity"),
                    ("big-ip", "f5 big-ip"),
                    ("f5", "f5"),
                    ("aws waf", "aws waf"),
                    ("amazon", "aws waf"),
                    ("imperva", "imperva"),
                    ("barracuda", "barracuda"),
                    ("safedog", "safedog"),
                    ("安全狗", "safedog"),
                    ("宝塔", "baota"),
                    ("btwaf", "baota"),
                    ("阿里云", "aliyun waf"),
                    ("aliyun", "aliyun waf"),
                    ("腾讯云", "tencent waf"),
                    ("tencent", "tencent waf"),
                    ("qianxin", "360 waf"),
                    ("360", "360 waf"),
                )
                _lower = output.lower()
                for _kw, _typ in _waf_kws:
                    if _kw.isascii():
                        _hit = _re.search(r"\b" + _re.escape(_kw) + r"\b", _lower)
                    else:
                        _hit = _kw in _lower
                    if _hit:
                        waf_type = _typ
                        break
                if not waf_type:
                    for line in output.splitlines():
                        if "WAF" in line:
                            waf_type = line.strip()
                            break
            return {"has_waf": has_waf, "waf_type": waf_type}
        except asyncio.TimeoutError:
            # 2026-10-04: Same as `_extract_via_cli`. `asyncio.wait_for` timeout only throws
            await kill_subprocess_on_timeout(process)
            return {"has_waf": False, "waf_type": "", "error": "timeout"}
        except asyncio.CancelledError:
            await kill_subprocess_on_timeout(process)
            raise
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            return {"has_waf": False, "waf_type": "", "error": "check failed"}

    async def confirm(
        self,
        url: str,
        parameter: str,
        data: str = None,
        method: str = "GET",
        level: int = 2,
        risk: int = 1,
        timeout: int = 120,
    ) -> Dict:
        """轻量注入确认（POC 级，不提取数据）：仅验证注入点是否存在。

        用于把引擎检出的 SQLi 升级为 sqlmap 实锤；失败不影响原检测结果。
        """
        sqlmap = self._get_sqlmap_path()
        cookie = self._get_cookie()
        cmd = _invoke(sqlmap) + [
            "-u", url,
            "--level", str(level),
            "--risk", str(risk),
            "--batch",
            "--timeout", "30",
        ]
        if parameter:
            cmd.extend(["-p", parameter])
        if method == "POST" and data:
            cmd.extend(["--data", data])
        if cookie:
            cmd.extend(["--cookie", cookie])
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **({"env": _subprocess_env()} or {}),
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
            out = (stdout or b"").decode(errors="replace")
            confirmed = _line_confirms_injection(out)
            return {
                "confirmed": confirmed,
                "parameter": parameter,
                "evidence": (out[-500:] if not confirmed else "sqlmap 确认注入点存在"),
            }
        except asyncio.TimeoutError:
            await kill_subprocess_on_timeout(process)
            return {"confirmed": False, "parameter": parameter, "evidence": "timeout"}
        except asyncio.CancelledError:
            await kill_subprocess_on_timeout(process)
            raise
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"💉 [SQLMap] 轻量确认失败: {exc}")
            return {"confirmed": False, "parameter": parameter, "evidence": str(exc)}

    async def extract(
        self,
        url: str,
        parameter: str,
        data: str = None,
        method: str = "GET",
        timeout: int = 180,
        dbms: str = "",
    ) -> Dict:
        """SQLi 实锤后的最小化数据提取（只取数据库指纹，不导出业务数据表）。

        获取 DBMS banner / 当前库名 / 当前用户 / 是否 DBA，
        用于把“疑似注入”升级为“已验证可利用”，不做表数据 dump。

        ⚠️ G-03：属**数据提取类**动作（读库 → 已被利用的证明材料），默认合规档拒绝；
        `confirm`（只复核注入点是否存在）不受此限制。
        """
        _gate_data_extraction("extract", url)
        import re as _re

        sqlmap = self._get_sqlmap_path()
        cookie = self._get_cookie()
        cmd = _invoke(sqlmap) + [
            "-u", url,
            "--batch",
            "--level", "2",
            "--risk", "1",
            "--timeout", "30",
            "--banner",
            "--current-db",
            "--current-user",
            "--is-dba",
            "--union-check",
            "--tables",
        ]
        if parameter:
            cmd.extend(["-p", parameter])
        if method == "POST" and data:
            cmd.extend(["--data", data])
        if cookie:
            cmd.extend(["--cookie", cookie])
        if dbms:
            cmd.extend(["--dbms", str(dbms)])
            logger.info(f"💉 [SQLMap] 限定 DBMS={dbms}（来自 recon 指纹）")

        def _grab(text: str, label: str) -> str:
            match = _re.search(label + r"\s*:?\s*'?([^\n']+)'?", text, _re.IGNORECASE)
            return match.group(1).strip() if match else ""

        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **({"env": _subprocess_env()} or {}),
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
            out = (stdout or b"").decode(errors="replace")
            banner = _grab(out, "banner")
            current_db = _grab(out, "current database")
            current_user = _grab(out, "current user")
            is_dba = (
                "current user is dba: true" in out.lower()
                or "is dba: true" in out.lower()
            )
            tables = self._parse_tables_only(out, current_db)
            union_pos = self._parse_union_position(out)
            return {
                "extracted": bool(banner or current_db or current_user),
                "banner": banner,
                "current_db": current_db,
                "current_user": current_user,
                "is_dba": is_dba,
                "tables": tables,
                "union_position": union_pos,
                "raw_tail": out[-600:],
            }
        except asyncio.TimeoutError:
            await kill_subprocess_on_timeout(process)
            return {"extracted": False, "evidence": "timeout"}
        except asyncio.CancelledError:
            await kill_subprocess_on_timeout(process)
            raise
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[SQLMap] 数据提取失败: {exc}")
            return {"extracted": False, "evidence": str(exc)}




    def _parse_tables_only(self, out: str, current_db: str) -> List[str]:
        """从 sqlmap 输出解析数据库表名列表（仅表名，不涉及行/列数据）。"""
        import re as _re
        names: List[str] = []
        for line in out.splitlines():
            if "table" not in line.lower():
                continue
            cells = [c.strip() for c in line.split("|") if c.strip()]
            for cell in cells:
                if _re.fullmatch(r"[A-Za-z0-9_\-]+", cell) and len(cell) <= 64:
                    names.append(cell)
        seen = set()
        uniq = []
        for n in names:
            if n not in seen:
                seen.add(n)
                uniq.append(n)
        return uniq[:50]

    def _parse_union_position(self, out: str) -> str:
        """从 sqlmap 输出提取 UNION 回显位（如 'position: 2'）。"""
        import re as _re
        m = _re.search(r"position[^0-9]{0,4}([0-9]+)", out, _re.IGNORECASE)
        if m:
            return m.group(1)
        m = _re.search(r"column[^0-9]{0,4}([0-9]+)", out, _re.IGNORECASE)
        if m:
            return m.group(1)
        return ""

    async def enumerate_columns(
        self,
        url: str,
        parameter: str,
        data: str = None,
        method: str = "GET",
        db: str = "",
        timeout: int = 180,
    ) -> Dict:
        """B4: 列枚举 —— ORDER BY 二分探测列数 + UNION 冒烟回显位，不 dump 任何业务数据。

        验证注入面：通过 sqlmap 的 --columns -D <db> 仅枚举表列名（structure 而非数据）。
        为控制时间与流量，默认由调用方在已确认注入后主动触发（extract 不做 --columns，
        extract 只做 --tables 表名）。本方法供上层按需调用。

        ⚠️ G-03：属**数据提取类**动作（结构枚举），默认合规档拒绝。
        """
        _gate_data_extraction("enumerate_columns", url)
        import re as _re
        sqlmap = self._get_sqlmap_path()
        cookie = self._get_cookie()
        cmd = _invoke(sqlmap) + [
            "-u", url,
            "--batch",
            "--level", "2",
            "--risk", "1",
            "--timeout", "30",
            "--columns",
            "--union-check",
        ]
        if db:
            cmd.extend(["-D", db])
        else:
            cmd.extend(["--current-db"])
        if parameter:
            cmd.extend(["-p", parameter])
        if method == "POST" and data:
            cmd.extend(["--data", data])
        if cookie:
            cmd.extend(["--cookie", cookie])

        def _grab_cols(text: str) -> List[str]:
            names: List[str] = []
            for line in text.splitlines():
                if "column" not in line.lower():
                    continue
                cells = [c.strip() for c in line.split("|") if c.strip()]
                for cell in cells:
                    if _re.fullmatch(r"[A-Za-z0-9_\-]+", cell) and len(cell) <= 64:
                        names.append(cell)
            seen = set()
            out = []
            for n in names:
                if n not in seen:
                    seen.add(n)
                    out.append(n)
            return out[:50]

        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **({"env": _subprocess_env()} or {}),
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
            out = (stdout or b"").decode(errors="replace")
            return {
                "extracted": bool(out.strip()),
                "columns": _grab_cols(out),
                "union_position": self._parse_union_position(out),
                "raw_tail": out[-800:],
            }
        except asyncio.TimeoutError:
            await kill_subprocess_on_timeout(process)
            return {"extracted": False, "evidence": "timeout"}
        except asyncio.CancelledError:
            await kill_subprocess_on_timeout(process)
            raise
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[SQLMap] 列枚举失败: {exc}")
            return {"extracted": False, "evidence": str(exc)}


# ============================================================
# ============================================================
async def ensure_sqlmap_api() -> bool:
    """扫描启动时确保 sqlmapapi 守护进程可用（不可用返回 False → 回退 CLI）。"""
    try:
        return await SQLMapAPIDaemon.ensure_running()
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"💉 [SQLMap] API 守护进程未启动: {exc}")
        return False


async def stop_sqlmap_api() -> None:
    """扫描结束时停止 sqlmapapi 守护进程。"""
    try:
        await SQLMapAPIDaemon.stop()
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"💉 [SQLMap] API 守护进程停止异常: {exc}")
