# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 1 模块 2：插件市场 —— 从 GitHub Releases 拉取插件。

职责：下载 zip → 校验 SHA256 → 解压到 thirdparty/plugins/{name}/ →
动态导入 entry 模块 → 注册钩子到 PluginManager。

配置项：core/settings.py 增加 PLUGIN_MARKET_REPO（默认 vulnclaw/plugins）。

------------------------------------------------------------------
插件事件载荷契约 v1（CONTRACT_VERSION = 1，2026-10-15 冻结）
------------------------------------------------------------------
在此之前 `**payload` 的字段/类型全仓没有任何约定（`PluginManager` 旧 docstring
自陈「载荷契约未定义」）。本节是**唯一权威定义**；扫描链路的三个锚点（插入后）
与所有守卫都以此为准。

三个事件（事件名即 `plugin_manifest.yaml` 的 `hooks:` 键名）：

``on_scan_start`` —— 扫描开始（recon 之前）::

    target:          str    # 原样 self.target，未规范化
    profile:         str    # 扫描档位名，空串 = 未选档
    engine_count:    int    # len(self.engines)
    scan_started_at: str    # "%Y-%m-%d %H:%M:%S"，与 report["scan_time"] 同格式

``on_vuln_found`` —— 命中并**已入库**一条 finding（同步上下文，见下方桥接）::

    target:          str
    finding:         dict   # **浅拷贝**（dict(finding)），插件不得改动主链路对象

``on_scan_end`` —— 收尾（report 生成之后、return 之前）::

    target:          str
    findings_count:  int
    elapsed_seconds: float
    complete:        bool   # coverage verdict 的 complete，取不到则 False

契约纪律（改动前先读）：
  1. **只允许上述键**。新增键 = 破坏性变更，必须同批把 ``CONTRACT_VERSION`` +1
     并同步 ``tests/test_plugin_market.py`` 里的契约守卫。
  2. 载荷值必须**可 JSON 序列化**（插件常要落盘/转发）。
  3. 插件**不得**改动 ``finding``：主链路传浅拷贝。
  4. 事件是**通知**，不是拦截点：钩子返回值一律忽略，插件无法否决 finding，
     也无法改变扫描流程。
  5. 派发**永远 fail-open**：任何插件异常只 warning，绝不影响扫描
     （见 ``PluginManager.dispatch_hook``）。

派发入口（模块级两个函数，按上下文选；二者都是唯一出口，不要直接建
``PluginManager`` 实例去调 ``dispatch_hook``）：
  · 已处于 async 上下文 → ``await dispatch_plugin_event(event, **payload)``
  · 处于同步上下文（如 ``orchestrator._add_finding``） →
    ``dispatch_plugin_event_sync(event, **payload)``
    该桥接只在**已有运行中的事件循环**时 ``create_task``，否则记一条 debug 并跳过
    —— 绝不 ``asyncio.run()``（会炸在运行中的循环上），也绝不为插件阻塞扫描。
"""
import hashlib
import json
import os
import shutil
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
import yaml

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

GITHUB_API = "https://api.github.com/repos/{repo}/releases"

# Plugin event payload contract version (see module docstring 'Plugin Event Payload Contract v1').
# Adding/deleting payload keys = breaking change ⇒ must increment by +1.
CONTRACT_VERSION = 1

# Three predefined event names (order is the call sequence on the scan path: Start → Hit → End).
PLUGIN_EVENTS = ("on_scan_start", "on_vuln_found", "on_scan_end")

# Executable copy of the contract v1 (**module docstring is the authoritative description**, this is the machine-readable form of the same contract).
# Assert directly on this in guard tests; use it for warning-only self-checks in dispatch paths with plugins.
EVENT_PAYLOAD_V1: Dict[str, Dict[str, type]] = {
    "on_scan_start": {
        "target": str,
        "profile": str,
        "engine_count": int,
        "scan_started_at": str,
    },
    "on_vuln_found": {
        "target": str,
        "finding": dict,
    },
    "on_scan_end": {
        "target": str,
        "findings_count": int,
        "elapsed_seconds": float,
        "complete": bool,
    },
}

# Mark for contract violation events to warn only once (to avoid screen flashing for each finding)
_CONTRACT_WARNED: list = []



class ChecksumMismatchError(RuntimeError):
    """下载文件的 SHA256 校验不匹配。"""


class PluginLoadError(RuntimeError):
    """插件动态导入或钩子注册失败。"""


class PluginManifestError(RuntimeError):
    """插件 manifest 文件缺失或格式错误。"""


class PluginNotFoundError(RuntimeError):
    """插件未找到（远程列表中不存在或本地未安装）。"""


class DownloadError(RuntimeError):
    """插件下载失败（网络错误、限流、超时等）。"""



def _get_plugins_dir() -> Path:
    """获取插件目录（支持 settings.PLUGIN_DIR 动态覆盖）。"""
    plugin_dir = settings.PLUGIN_DIR
    if plugin_dir:
        p = Path(plugin_dir)
    else:
        p = Path("thirdparty/plugins")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _get_manifest_path() -> Path:
    """获取 manifest 文件路径。"""
    return _get_plugins_dir() / "plugins_manifest.json"


def _get_signature_manifest_path() -> Path:
    """获取本地加载型插件的签名清单路径（plugin_signatures.json）。"""
    return _get_plugins_dir() / "plugin_signatures.json"


_SIGNATURE_WARNED: list = []


# --- PluginManager ---

class PluginManager:
    """已安装插件的钩子注册中心。

    ⚠️ 2026-10-14 状态更正（原文写「引擎在对应时机调用 dispatch_hook(...)」——
    这句**当时是假的**，属「文档承诺 > 实现」）；2026-10-15 接线后更新如下：

      · **注册侧已接线**：`_register_plugin_hooks()` 在 install 时被调用（本文件
        `install_plugin` 的第 7 步），插件钩子确实会进 `self._hooks`。
      · **派发侧（本文件部分）已接线**：三事件由 `plugin_market.dispatch_plugin_event()`
        / `dispatch_plugin_event_sync()` 统一出口派发，载荷契约 v1 与派发行为均由
        `tests/test_plugin_market.py` 的守卫钉住（注册假插件 → 真派发三事件）。
        模块级函数是**唯一**派发入口 ⇒ 新增锚点请复用它，不要直接调
        `dispatch_hook`，否则 `has_hooks()` 的零成本短路会被绕过。
      · **扫描链路上的 3 个调用锚点尚未插入**（如实登记，勿再写成已接线）：
        锚点位于 `ai/orchestration/orchestrator.py`（起扫 / `_add_finding` / 收尾 return 前），
        该文件 2026-10-15 属另一 agent 的编辑范围，本次未改动。补丁文本见
        `_runtime_cache/verify/acc/WIRING_DONE.md`。⇒ **当前状态：能力可用、锚点待插**，
        在锚点插入前扫描过程中不会真的产生事件（`has_hooks()` 为假，派发为零成本空操作）。
      · **载荷契约已冻结为 v1**：见模块 docstring「插件事件载荷契约 v1」
        （`CONTRACT_VERSION = 1`）。此前该契约全仓不存在，是本次接线时定义的。
    """

    def __init__(self):
        self._hooks: Dict[str, List[callable]] = {}
        self._installed: Dict[str, Dict] = {}

    def register(self, plugin_name: str, hooks: Dict[str, str], module: Any) -> None:
        """注册插件钩子。hooks 形如 {"on_vuln_found": "send_slack_alert"}。"""
        for event, func_name in hooks.items():
            func = getattr(module, func_name, None)
            if func is None:
                raise PluginLoadError(
                    f"插件 {plugin_name} 缺少钩子函数: {event} → {func_name}"
                )
            self._hooks.setdefault(event, []).append(func)
            logger.info(f"   [PluginManager] 注册钩子: {plugin_name}.{event} → {func_name}")
        self._installed[plugin_name] = {"hooks": list(hooks.keys()), "module": module}

    def unregister(self, plugin_name: str) -> None:
        """移除插件的所有钩子。"""
        info = self._installed.pop(plugin_name, None)
        if info is None:
            return
        for event in info["hooks"]:
            self._hooks[event] = [
                f for f in self._hooks.get(event, []) if f not in info["module"].__dict__.values()
            ]

    async def dispatch_hook(self, event_name: str, **payload: Any) -> None:
        """触发事件钩子（异步执行所有注册函数）。"""
        import asyncio
        for func in self._hooks.get(event_name, []):
            try:
                result = func(**payload)
                if asyncio.iscoroutine(result):
                    await result
            except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.warning(f"   [PluginManager] 钩子 {event_name} 异常: {exc}")

    def list_registered(self) -> List[str]:
        return list(self._installed.keys())

    def has_hooks(self, event_name: str) -> bool:
        """该事件是否已有插件注册。

        派发侧用它做**零成本短路**（`on_vuln_found` 在热路径上，每条 finding 都会调），
        同时避免读 `_hooks` 私有属性 —— 插件生态未启用时派发退化为一次 dict 查询。
        """
        return bool(self._hooks.get(event_name))


_plugin_manager: Optional[PluginManager] = None


def get_plugin_manager() -> PluginManager:
    global _plugin_manager
    if _plugin_manager is None:
        _plugin_manager = PluginManager()
    return _plugin_manager


# --- Event dispatch (unique entry point; contract see module docstring 'Plugin Event Payload Contract v1') ---

def _warn_contract_once(event_name: str, payload: Dict[str, Any]) -> None:
    """契约自检：缺键/类型不符只 warning 一次，**绝不**拦派发。

    这是给「锚点写错字段名」这类接线事故留的线索：静默传错键会让插件永远收到
    空值，正是本项目「不静默失能」纪律要防的形态。
    """
    expected = EVENT_PAYLOAD_V1.get(event_name)
    if not expected:
        return
    problems = [k for k in expected if k not in payload]
    problems += [
        f"{k}={type(payload[k]).__name__}（期望 {t.__name__}）"
        for k, t in expected.items()
        if k in payload and not isinstance(payload[k], t)
    ]
    if problems and not _CONTRACT_WARNED:
        _CONTRACT_WARNED.append(True)
        logger.warning(
            f"   [plugin_market] ⚠️ 事件 {event_name} 载荷偏离契约 v{CONTRACT_VERSION}（仅告警，"
            f"不影响派发）: {problems}"
        )


async def dispatch_plugin_event(event_name: str, **payload: Any) -> None:
    """**async 上下文**的派发入口（fail-open）。

    与 `PluginManager.dispatch_hook` 的区别：多了 `has_hooks()` 零成本短路与契约告警。
    无插件注册时是一次 dict 查询后立即返回。
    """
    try:
        pm = get_plugin_manager()
        if not pm.has_hooks(event_name):
            return
        _warn_contract_once(event_name, payload)
        await pm.dispatch_hook(event_name, **payload)
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.debug(f"   [plugin_market] 事件 {event_name} 派发失败（忽略）: {exc}")


def dispatch_plugin_event_sync(event_name: str, **payload: Any) -> None:
    """**同步上下文**的派发入口（fail-open，不阻塞、不抛错）。

    用于扫描链路上的同步函数（典型：`orchestrator._add_finding`）。语义：
      · 无插件注册 → 立即返回（零成本）；
      · 有运行中的事件循环 → `loop.create_task(...)` 异步派发，**不等待**；
      · **没有**运行中的事件循环 → 记一条 debug 并跳过。

    为什么不 `asyncio.run()`：`asyncio.run()` 在已有运行循环的线程里会抛
    `RuntimeError`，把它塞进扫描热路径等于给自己埋雷。插件是增强项，
    「没有循环就拿不到事件」是明确且可接受的降级——绝不为了插件阻塞或改写主流程。
    """
    import asyncio

    try:
        pm = get_plugin_manager()
        if not pm.has_hooks(event_name):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.debug(
                f"   [plugin_market] 事件 {event_name} 无运行中的事件循环，跳过派发（不影响扫描）"
            )
            return
        _warn_contract_once(event_name, payload)
        loop.create_task(pm.dispatch_hook(event_name, **payload))
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.debug(f"   [plugin_market] 事件 {event_name} 派发失败（忽略）: {exc}")



def _load_installed_manifest() -> Dict:
    """读取本地 plugins_manifest.json。"""
    manifest_path = _get_manifest_path()
    if not manifest_path.exists():
        return {"plugins": {}}
    try:
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"plugins": {}}


def _save_installed_manifest(manifest: Dict) -> None:
    """写入 manifest（原子写入）。"""
    manifest_path = _get_manifest_path()
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = manifest_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(manifest_path)


def _get_plugins_dict(manifest: Dict) -> Dict:
    """从 manifest 中提取 plugins 字典，兼容两种格式：
    1. {"plugins": {"name": {...}}} — 标准格式
    2. {"name": {...}} — 扁平格式（测试 mock / 旧版本）
    """
    if "plugins" in manifest and isinstance(manifest["plugins"], dict):
        return manifest["plugins"]
    return {k: v for k, v in manifest.items() if k not in ("plugins",)}



def _download_plugin_zip(download_url: str, dest_path: str) -> str:
    """下载插件 zip 到指定路径。

    Returns:
        下载后的本地文件路径。

    Raises:
        DownloadError: 网络错误、超时、HTTP 非 200。
    """
    try:
        resp = requests.get(download_url, timeout=60, stream=True)
        if resp.status_code != 200:
            raise DownloadError(
                f"下载失败 HTTP {resp.status_code}: {download_url}"
            )
        with open(dest_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                f.write(chunk)
        logger.debug(f"   [plugin_market] 下载完成: {dest_path}")
        return dest_path
    except requests.exceptions.Timeout:
        raise DownloadError(f"下载超时: {download_url}")
    except requests.exceptions.ConnectionError as exc:
        raise DownloadError(f"下载连接失败: {download_url} - {exc}")
    except DownloadError:
        raise
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        raise DownloadError(f"下载异常: {download_url} - {exc}")


def _verify_sha256(zip_path: str, expected_sha256: str) -> bool:
    """校验 zip 文件的 SHA256。

    Returns:
        True 表示校验通过，False 表示不匹配。

    ⚠️ 2026-10-15 安全姿态（**显式 opt-out，不是 fail-closed**）：
    期望值为空时本函数**仍然放行**（返回 True），因为期望值与被校验文件来自
    **同一个 API 响应**（`list_available_plugins` 的 `digest` 字段，`:385`
    `"sha256": asset.get("digest", "")`），GitHub 老 release 上该字段确为空 ⇒
    收紧为 False 会让所有无 digest 的 release 装不上（`tests/test_sprint1.py:464`
    已把「空期望值 → True」钉为既有语义）。

    ⇒ 因此本仓库的立场是：**无 digest = 未做完整性校验，属于调用方显式接受的风险**，
    但绝不静默——日志级别已从 `debug`（默认不可见）升为 `warning`，且该事实会经
    `install_plugin` 的返回值 `"verified"` 键向上透露，使运维可审计。
    真正的收紧（要求 digest）需要新配置键，属产品决策，见 `docs/SUPPLY_CHAIN.md:136`。
    """
    if not expected_sha256:
        logger.warning(
            "   [plugin_market] ⚠️ 上游未提供 SHA256 digest，本次安装**未做完整性校验**"
            "（显式 opt-out，非 fail-closed）"
        )
        return True
    h = hashlib.sha256()
    with open(zip_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    actual = h.hexdigest()
    if actual != expected_sha256:
        logger.warning(
            f"   [plugin_market] SHA256 校验失败: 期望={expected_sha256} 实际={actual}"
        )
        return False
    return True


def _check_local_plugin_signature(plugin_name: str, entry_path: Path) -> bool:
    """本地加载型插件的签名清单校验（**仅 1/5 路径 fail-closed**）。

    清单 ``<plugins_dir>/plugin_signatures.json`` 形如 {"<name>": "<sha256>"}：
      - 存在且含该插件 → 哈希不匹配直接拒绝加载（记 error）；匹配则放行。
      - 存在但不含该插件 → warning 并继续（兼容旧插件）。
      - 缺失 → 一次性 warning（提示可生成清单）并继续。
    返回 True 表示放行；fail-closed 时抛出 PluginLoadError。

    ⚠️ 2026-10-15 措辞更正：本函数旧 docstring 首行写「（fail-closed）」，
    但实测 **5 条路径里只有 1 条真 fail-closed**（`plugin_signatures.json` 存在、
    含该插件、且签名非空时的哈希不匹配）；其余 4 条（清单缺失 / JSON 解析失败 /
    插件不在清单 / 签名为空）都是 warning 后**放行**。此前
    `docs/records/PROJECT_RECORD.md:204` 的「SHA256 fail-closed」属过度声明，
    已按实现更正。真正的签名信任根设计见 `docs/SUPPLY_CHAIN.md:108-114`（草案）。
    """
    sig_path = _get_signature_manifest_path()
    if not sig_path.exists():
        global _SIGNATURE_WARNED
        if not _SIGNATURE_WARNED:
            _SIGNATURE_WARNED = True
            logger.warning(
                f"⚠️ 未找到插件签名清单 {sig_path}，跳过本地签名校验（可用构建脚本生成）"
            )
        return True
    try:
        sigs = json.loads(sig_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning(f"⚠️ 插件签名清单解析失败，跳过校验: {exc}")
        return True
    if plugin_name not in sigs:
        logger.warning(f"⚠️ 插件 {plugin_name} 不在签名清单中，跳过校验（兼容旧插件）")
        return True
    expected = str(sigs.get(plugin_name) or "").strip()
    if not expected:
        logger.warning(f"⚠️ 插件 {plugin_name} 签名为空，跳过校验")
        return True
    if not _verify_sha256(str(entry_path), expected):
        logger.error(f"🚫 插件 {plugin_name} 本地签名校验失败（fail-closed），拒绝加载")
        raise PluginLoadError(
            f"插件 {plugin_name} 签名校验失败：请重新安装或更新 plugin_signatures.json。"
        )
    return True


def _extract_plugin(zip_path: str, plugin_dir: Path) -> Path:
    """解压 zip 到插件目录。

    Returns:
        解压后的插件目录路径。
    """
    plugin_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(plugin_dir)
    os.unlink(zip_path)
    logger.debug(f"   [plugin_market] 解压完成: {plugin_dir}")
    return plugin_dir


def _load_plugin_manifest(plugin_dir: Path) -> Dict:
    """读取插件目录中的 plugin_manifest.yaml。

    Returns:
        manifest 字典。

    Raises:
        PluginManifestError: 文件缺失或格式错误。
    """
    pmf_path = plugin_dir / "plugin_manifest.yaml"
    if not pmf_path.exists():
        raise PluginManifestError(f"plugin_manifest.yaml not found in {plugin_dir}")
    try:
        return yaml.safe_load(pmf_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PluginManifestError(f"plugin_manifest.yaml 解析失败: {exc}")


def _register_plugin_hooks(plugin_name: str, manifest: Dict) -> bool:
    """动态导入 entry 模块并注册钩子到 PluginManager。

    Returns:
        True 表示注册成功。

    Raises:
        PluginLoadError: 动态导入失败或钩子函数缺失。
    """
    import importlib.util

    plugin_dir = Path(manifest.get("_plugin_dir", ""))
    entry = manifest.get("entry", "main.py")
    entry_path = plugin_dir / entry

    # Local loading plugins: signature list verification (fail-closed; missing/not on the list = warning pass, do not disrupt download verification)
    _check_local_plugin_signature(plugin_name, entry_path)

    spec = importlib.util.spec_from_file_location(f"plugin_{plugin_name}", entry_path)
    if spec is None or spec.loader is None:
        raise PluginLoadError(f"无法导入 entry: {entry_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    pm = get_plugin_manager()
    hooks = manifest.get("hooks", {})
    pm.register(plugin_name, hooks, module)
    return True



def list_available_plugins() -> List[Dict]:
    """从 GitHub Releases 拉取可用插件列表。

    Returns:
        [{"name": str, "version": str, "description": str,
          "sha256": str, "download_url": str}]

    Raises:
        DownloadError: 网络错误、超时、HTTP 403 限流等。
    """
    repo = settings.plugin_market_repo
    url = GITHUB_API.format(repo=repo)
    try:
        resp = requests.get(url, timeout=15, headers={"Accept": "application/vnd.github+json"})
        if resp.status_code == 403:
            raise DownloadError(f"GitHub API 返回 403 (rate limit): {resp.text[:200]}")
        if resp.status_code != 200:
            raise DownloadError(f"GitHub API 返回 HTTP {resp.status_code}")
        releases = resp.json()
    except requests.exceptions.Timeout:
        raise DownloadError("GitHub API 请求超时 (timeout)")
    except requests.exceptions.ConnectionError as exc:
        raise DownloadError(f"GitHub API 连接失败: {exc}")
    except TimeoutError:
        raise DownloadError("GitHub API 请求超时 (timeout)")
    except DownloadError:
        raise
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        raise DownloadError(f"GitHub API 异常: {exc}")

    # 1. GitHub Releases API: [{"tag_name": "v1.0", "assets": [{"name": "x.zip", ...}]}]
    plugins: List[Dict] = []
    for item in releases:
        if isinstance(item, dict) and "assets" in item:
            for asset in item.get("assets", []):
                plugins.append({
                    "name": asset["name"].replace(".zip", ""),
                    "version": item.get("tag_name", "unknown"),
                    "description": (item.get("body") or "")[:200],
                    "sha256": asset.get("digest", ""),
                    "download_url": asset.get("browser_download_url", ""),
                })
        elif isinstance(item, dict) and "name" in item:
            plugins.append(item)
    return plugins


def install_plugin(name: str, version: str = "latest") -> Dict:
    """下载并安装插件。

    流程：检查已安装 → 拉取列表 → 下载 zip → 校验 SHA256 → 解压 → 读取 manifest → 注册钩子。

    Returns:
        {"success": bool, "path": str|None, "error": str|None, "verified": bool|None}

        ``verified``（2026-10-15 新增键，向后兼容）是该插件包是否**真的**做过
        SHA256 完整性校验：上游未提供 digest 时为 False（见 `_verify_sha256`
        的显式 opt-out 说明）；已安装早退时无从得知，为 None。
        新增此键的目的：让「装了个没校验的插件」对调用方**可见**，而不是只留在日志里。

    Raises:
        PluginNotFoundError: 插件在远程列表中不存在。
        ChecksumMismatchError: SHA256 校验失败。
        DownloadError: 下载失败。
        PluginManifestError: manifest 文件缺失或格式错误。
        PluginLoadError: 动态导入失败。
    """
    manifest = _load_installed_manifest()
    plugins_dict = _get_plugins_dict(manifest)
    if name in plugins_dict:
        return {
            "success": True,
            "path": plugins_dict[name]["path"],
            "error": "already_installed",
            "verified": None,
        }

    available = list_available_plugins()
    target = None
    for p in available:
        if p["name"] == name and (version == "latest" or p["version"] == version):
            target = p
            break
    if target is None:
        raise PluginNotFoundError(f"插件 {name}@{version} not found in plugin market")

    plugins_dir = _get_plugins_dir()
    plugin_dir = plugins_dir / name
    plugin_dir.mkdir(parents=True, exist_ok=True)
    zip_path = str(plugin_dir / f"{name}.zip")

    _download_plugin_zip(target["download_url"], zip_path)

    expected_sha256 = str(target.get("sha256") or "")
    if not _verify_sha256(zip_path, expected_sha256):
        if os.path.exists(zip_path):
            os.unlink(zip_path)
        shutil.rmtree(plugin_dir, ignore_errors=True)
        raise ChecksumMismatchError(
            f"SHA256 校验失败: 插件={name} 期望={target.get('sha256', '')}"
        )
    verified = bool(expected_sha256)

    _extract_plugin(zip_path, plugin_dir)

    pmf = _load_plugin_manifest(plugin_dir)

    pmf["_plugin_dir"] = str(plugin_dir)
    _register_plugin_hooks(name, pmf)

    if "plugins" not in manifest:
        manifest["plugins"] = {}
    from datetime import datetime, timezone
    manifest["plugins"][name] = {
        "version": pmf.get("version", "0.0.0"),
        "path": str(plugin_dir),
        "hooks": list(pmf.get("hooks", {}).keys()),
        "installed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    _save_installed_manifest(manifest)
    logger.info(f"📦 插件 {name} 安装成功: {plugin_dir}")
    return {"success": True, "path": str(plugin_dir), "error": None, "verified": verified}


def list_installed_plugins() -> List[Dict]:
    """返回已安装插件列表。"""
    manifest = _load_installed_manifest()
    plugins_dict = _get_plugins_dict(manifest)
    return [
        {"name": name, **info}
        for name, info in plugins_dict.items()
    ]


def uninstall_plugin(name: str) -> bool:
    """卸载插件：删除目录 + 移除 manifest + 注销钩子。

    Returns:
        True 表示卸载成功。

    Raises:
        PluginNotFoundError: 插件未安装。
    """
    manifest = _load_installed_manifest()
    plugins_dict = _get_plugins_dict(manifest)
    info = plugins_dict.pop(name, None)
    if info is None:
        raise PluginNotFoundError(f"插件 {name} 未安装 (not installed)")
    if "plugins" in manifest:
        manifest["plugins"].pop(name, None)
    else:
        manifest.pop(name, None)
    shutil.rmtree(info.get("path", ""), ignore_errors=True)
    pm = get_plugin_manager()
    pm.unregister(name)
    _save_installed_manifest(manifest)
    logger.info(f"🗑️ 插件 {name} 已卸载")
    return True
