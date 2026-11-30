#!/usr/bin/env python3
"""
插件市场远程拉取工具测试脚本
Sprint 1 验收专用

测试覆盖：
1. list_available_plugins() - 从 GitHub 拉取插件列表
2. install_plugin(name, version) - 下载、校验、解压、安装
3. uninstall_plugin(name) - 删除插件
4. 钩子注册与调用
5. 断网/限流等异常场景降级
"""

import sys
import tempfile
import shutil
import pytest
from unittest.mock import patch, MagicMock
from pathlib import Path

# 确保项目根目录在 sys.path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from vulnclaw.core.plugin_market import (  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
    list_available_plugins,
    install_plugin,
    uninstall_plugin,
    list_installed_plugins,
    ChecksumMismatchError,
    PluginNotFoundError,
    DownloadError,
)
from vulnclaw.core.settings import settings  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


# ============================================================
# Fixtures
# ============================================================

@pytest.fixture
def mock_github_response():
    """模拟 GitHub API 返回的插件列表"""
    return [
        {
            "name": "slack_notifier",
            "version": "1.0.0",
            "description": "Send vulnerability alerts to Slack",
            "sha256": "abc123def456",
            "download_url": "https://github.com/vulnclaw/plugins/releases/download/v1.0.0/slack_notifier.zip",
            "dependencies": ["requests"],
            "hooks": ["on_vuln_found"],
        },
        {
            "name": "nuclei_updater",
            "version": "1.2.0",
            "description": "Auto-update nuclei templates before scan",
            "sha256": "def789ghi012",
            "download_url": "https://github.com/vulnclaw/plugins/releases/download/v1.2.0/nuclei_updater.zip",
            "dependencies": ["subprocess"],
            "hooks": ["on_scan_start"],
        },
        {
            "name": "jira_integration",
            "version": "0.9.0",
            "description": "Create Jira issues from findings",
            "sha256": "jkl345mno678",
            "download_url": "https://github.com/vulnclaw/plugins/releases/download/v0.9.0/jira_integration.zip",
            "dependencies": ["requests"],
            "hooks": ["on_vuln_found"],
        },
    ]


@pytest.fixture
def temp_plugin_dir():
    """临时插件目录，测试后自动清理"""
    tmp_dir = tempfile.mkdtemp(prefix="vulnclaw_plugins_")
    original_plugin_dir = settings.PLUGIN_DIR if hasattr(settings, "PLUGIN_DIR") else "thirdparty/plugins"

    # 临时覆盖
    settings.PLUGIN_DIR = tmp_dir
    yield tmp_dir

    # 清理（best-effort：IDE safe-delete 钩子可能抛 SystemExit，不能让 teardown 致命）
    settings.PLUGIN_DIR = original_plugin_dir
    try:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    except (Exception, SystemExit):  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        pass


# ============================================================
# 测试用例
# ============================================================

class TestPluginMarket:
    """插件市场核心功能测试"""

    # ---------- 列表拉取 ----------

    @patch("vulnclaw.core.plugin_market.requests.get")
    def test_list_available_plugins_success(self, mock_get, mock_github_response):
        """TC-PM-01: 正常拉取插件列表"""
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_github_response
        mock_get.return_value = mock_resp

        plugins = list_available_plugins()

        assert len(plugins) == 3
        assert plugins[0]["name"] == "slack_notifier"
        assert plugins[0]["version"] == "1.0.0"
        assert plugins[1]["name"] == "nuclei_updater"
        assert plugins[2]["name"] == "jira_integration"

    @patch("vulnclaw.core.plugin_market.requests.get")
    def test_list_available_plugins_github_403(self, mock_get):
        """TC-PM-02: GitHub API 返回 403（限流/无权限）"""
        mock_resp = MagicMock()
        mock_resp.status_code = 403
        mock_resp.text = "API rate limit exceeded"
        mock_get.return_value = mock_resp

        with pytest.raises(DownloadError) as exc:
            list_available_plugins()
        assert "403" in str(exc.value) or "rate limit" in str(exc.value).lower()

    @patch("vulnclaw.core.plugin_market.requests.get")
    def test_list_available_plugins_network_timeout(self, mock_get):
        """TC-PM-03: 网络超时降级"""
        mock_get.side_effect = TimeoutError("Connection timed out")

        with pytest.raises(DownloadError) as exc:
            list_available_plugins()
        assert "timeout" in str(exc.value).lower() or "Timeout" in str(exc.value)

    # ---------- 插件安装 ----------

    @patch("vulnclaw.core.plugin_market.list_available_plugins")
    @patch("vulnclaw.core.plugin_market._download_plugin_zip")
    @patch("vulnclaw.core.plugin_market._verify_sha256")
    @patch("vulnclaw.core.plugin_market._extract_plugin")
    @patch("vulnclaw.core.plugin_market._load_plugin_manifest")
    @patch("vulnclaw.core.plugin_market._register_plugin_hooks")
    def test_install_plugin_success(
        self,
        mock_register,
        mock_load_manifest,
        mock_extract,
        mock_verify,
        mock_download,
        mock_list,
        temp_plugin_dir,
        mock_github_response,
    ):
        """TC-PM-04: 正常安装插件"""
        mock_list.return_value = mock_github_response
        mock_download.return_value = "/tmp/plugin.zip"
        mock_verify.return_value = True
        mock_extract.return_value = Path(temp_plugin_dir) / "slack_notifier"
        mock_load_manifest.return_value = {
            "name": "slack_notifier",
            "version": "1.0.0",
            "entry": "main.py",
            "hooks": {"on_vuln_found": "send_slack_alert"},
        }
        mock_register.return_value = True

        result = install_plugin("slack_notifier", version="1.0.0")

        assert result["success"] is True
        assert "slack_notifier" in result["path"]
        assert result["error"] is None

    @patch("vulnclaw.core.plugin_market.list_available_plugins")
    def test_install_plugin_not_found(self, mock_list, temp_plugin_dir):
        """TC-PM-05: 插件不存在"""
        mock_list.return_value = []

        with pytest.raises(PluginNotFoundError) as exc:
            install_plugin("nonexistent_plugin")
        assert "not found" in str(exc.value).lower()

    @patch("vulnclaw.core.plugin_market.list_available_plugins")
    @patch("vulnclaw.core.plugin_market._download_plugin_zip")
    @patch("vulnclaw.core.plugin_market._verify_sha256")
    def test_install_plugin_checksum_mismatch(
        self,
        mock_verify,
        mock_download,
        mock_list,
        temp_plugin_dir,
        mock_github_response,
    ):
        """TC-PM-06: SHA256 校验失败"""
        mock_list.return_value = mock_github_response
        mock_download.return_value = "/tmp/plugin.zip"
        mock_verify.return_value = False  # 校验失败

        with pytest.raises(ChecksumMismatchError) as exc:
            install_plugin("slack_notifier")
        assert "sha256" in str(exc.value).lower() or "checksum" in str(exc.value).lower()

    @patch("vulnclaw.core.plugin_market.list_available_plugins")
    @patch("vulnclaw.core.plugin_market._download_plugin_zip")
    def test_install_plugin_download_failure(
        self,
        mock_download,
        mock_list,
        temp_plugin_dir,
        mock_github_response,
    ):
        """TC-PM-07: 下载失败"""
        mock_list.return_value = mock_github_response
        mock_download.side_effect = DownloadError("Connection refused")

        with pytest.raises(DownloadError) as exc:
            install_plugin("slack_notifier")
        assert "connection" in str(exc.value).lower() or "download" in str(exc.value).lower()

    # ---------- 已安装插件列表 ----------

    @patch("vulnclaw.core.plugin_market._load_installed_manifest")
    def test_list_installed_plugins(self, mock_load, temp_plugin_dir):
        """TC-PM-08: 列出已安装插件"""
        mock_load.return_value = {
            "slack_notifier": {
                "version": "1.0.0",
                "path": str(Path(temp_plugin_dir) / "slack_notifier"),
                "hooks": ["on_vuln_found"],
                "installed_at": "2026-08-29T16:00:00Z",
            },
            "nuclei_updater": {
                "version": "1.2.0",
                "path": str(Path(temp_plugin_dir) / "nuclei_updater"),
                "hooks": ["on_scan_start"],
                "installed_at": "2026-08-29T16:05:00Z",
            },
        }

        plugins = list_installed_plugins()

        assert len(plugins) == 2
        assert plugins[0]["name"] == "slack_notifier"
        assert plugins[1]["name"] == "nuclei_updater"

    # ---------- 卸载插件 ----------

    @patch("vulnclaw.core.plugin_market._load_installed_manifest")
    @patch("vulnclaw.core.plugin_market._save_installed_manifest")
    @patch("shutil.rmtree")
    def test_uninstall_plugin_success(self, mock_rmtree, mock_save, mock_load, temp_plugin_dir):
        """TC-PM-09: 正常卸载插件"""
        mock_load.return_value = {
            "slack_notifier": {
                "version": "1.0.0",
                "path": str(Path(temp_plugin_dir) / "slack_notifier"),
                "hooks": ["on_vuln_found"],
                "installed_at": "2026-08-29T16:00:00Z",
            },
        }

        result = uninstall_plugin("slack_notifier")

        assert result is True
        mock_rmtree.assert_called_once()
        mock_save.assert_called_once()

    @patch("vulnclaw.core.plugin_market._load_installed_manifest")
    def test_uninstall_plugin_not_installed(self, mock_load, temp_plugin_dir):
        """TC-PM-10: 卸载未安装的插件"""
        mock_load.return_value = {}

        with pytest.raises(PluginNotFoundError) as exc:
            uninstall_plugin("not_installed")
        assert "not installed" in str(exc.value).lower()


# ============================================================
# 插件事件派发 + 载荷契约 v1 守卫（2026-10-15 接线时新增）
# ============================================================

import types  # noqa: E402 - 与上方刻意的前置 import 同风格

import vulnclaw.core.plugin_market as _pm  # noqa: E402


@pytest.fixture
def fresh_pm(monkeypatch):
    """每个用例拿到**全新** PluginManager（不污染全局单例）。"""
    pm = _pm.PluginManager()
    monkeypatch.setattr(_pm, "_plugin_manager", pm)
    return pm


def _fake_plugin_module(calls):
    """造一个「像模块一样」的假插件：函数直接挂在 __dict__ 上。

    用 SimpleNamespace 而非类实例：`PluginManager.unregister` 依赖
    `module.__dict__.values()` 做剔除 —— 只有真挂在 __dict__ 上的函数才剔得掉，
    这也正是真插件模块（`spec.loader.exec_module(module)`）的形态。
    """
    def on_scan_start(target, profile, engine_count, scan_started_at):
        calls.append(("on_scan_start", {
            "target": target,
            "profile": profile,
            "engine_count": engine_count,
            "scan_started_at": scan_started_at,
        }))

    def on_vuln_found(target, finding):
        calls.append(("on_vuln_found", {"target": target, "finding": finding}))

    def on_scan_end(target, findings_count, elapsed_seconds, complete):
        calls.append(("on_scan_end", {
            "target": target,
            "findings_count": findings_count,
            "elapsed_seconds": elapsed_seconds,
            "complete": complete,
        }))

    return types.SimpleNamespace(
        on_scan_start=on_scan_start,
        on_vuln_found=on_vuln_found,
        on_scan_end=on_scan_end,
    )


class TestPluginEventContractV1:
    """契约守卫：钉住「已定义并文档化」这一事实（仓库自陈第 ① 条）。"""

    def test_contract_version_and_event_names_are_frozen(self):
        """CONTRACT_VERSION / PLUGIN_EVENTS 是公共 API，改动必须是有意的。"""
        assert _pm.CONTRACT_VERSION == 1
        assert _pm.PLUGIN_EVENTS == ("on_scan_start", "on_vuln_found", "on_scan_end")

    def test_payload_contract_v1_exact_keys_and_types(self):
        """载荷键与类型必须**逐位**吻合；增删键 = 破坏性变更，必须升版本。

        这条是防止「锚点写错字段名 ⇒ 插件永远收到空值」的静默失能形态。
        """
        assert set(_pm.EVENT_PAYLOAD_V1) == set(_pm.PLUGIN_EVENTS)
        assert _pm.EVENT_PAYLOAD_V1["on_scan_start"] == {
            "target": str,
            "profile": str,
            "engine_count": int,
            "scan_started_at": str,
        }
        assert _pm.EVENT_PAYLOAD_V1["on_vuln_found"] == {
            "target": str,
            "finding": dict,
        }
        assert _pm.EVENT_PAYLOAD_V1["on_scan_end"] == {
            "target": str,
            "findings_count": int,
            "elapsed_seconds": float,
            "complete": bool,
        }

    def test_contract_is_documented_in_module_docstring(self):
        """契约必须**写在模块 docstring 里**（此前全仓无任何约定）。"""
        doc = _pm.__doc__ or ""
        assert "插件事件载荷契约 v1" in doc
        for event in _pm.PLUGIN_EVENTS:
            assert event in doc, f"契约 docstring 未提及事件 {event}"
        for field in ("scan_started_at", "engine_count", "findings_count",
                      "elapsed_seconds", "complete"):
            assert field in doc, f"契约 docstring 未提及字段 {field}"

    def test_dispatch_entrypoints_are_public_and_documented(self):
        """派发入口必须是模块级公开函数（扫描链路只经它们派发）。"""
        assert callable(_pm.dispatch_plugin_event)
        assert callable(_pm.dispatch_plugin_event_sync)
        assert callable(_pm.PluginManager.has_hooks)


class TestPluginEventDispatch:
    """行为守卫：注册假插件 → 真派发三事件（仓库自陈第 ③ 条）。"""

    def test_three_events_reach_synthetic_plugin_with_correct_payload(self, fresh_pm):
        """三事件端到端：载荷键名与类型必须与契约 v1 完全一致。"""
        import asyncio

        calls = []
        fresh_pm.register("fake_plugin", {
            "on_scan_start": "on_scan_start",
            "on_vuln_found": "on_vuln_found",
            "on_scan_end": "on_scan_end",
        }, _fake_plugin_module(calls))

        async def _run():
            await _pm.dispatch_plugin_event(
                "on_scan_start", target="https://t.example", profile="fast",
                engine_count=7, scan_started_at="2026-10-15 02:00:00",
            )
            await _pm.dispatch_plugin_event(
                "on_vuln_found", target="https://t.example",
                finding={"id": "F1", "severity": "high"},
            )
            await _pm.dispatch_plugin_event(
                "on_scan_end", target="https://t.example", findings_count=3,
                elapsed_seconds=12.5, complete=True,
            )

        asyncio.run(_run())

        assert [c[0] for c in calls] == ["on_scan_start", "on_vuln_found", "on_scan_end"]
        start = calls[0][1]
        assert isinstance(start["target"], str) and isinstance(start["profile"], str)
        assert isinstance(start["engine_count"], int)
        assert isinstance(start["scan_started_at"], str)
        found = calls[1][1]
        assert isinstance(found["target"], str) and isinstance(found["finding"], dict)
        end = calls[2][1]
        assert isinstance(end["findings_count"], int)
        assert isinstance(end["elapsed_seconds"], float)
        assert isinstance(end["complete"], bool)

    def test_hook_exception_never_propagates_and_never_blocks_scan(self, fresh_pm):
        """**核心约束**：插件抛异常绝不能让扫描感知到。"""
        import asyncio

        calls = []

        def on_scan_start(target, profile, engine_count, scan_started_at):
            raise RuntimeError("插件爆炸（模拟第三方代码缺陷）")

        def on_vuln_found(target, finding):
            calls.append(finding["id"])

        mod = types.SimpleNamespace(on_scan_start=on_scan_start, on_vuln_found=on_vuln_found)
        fresh_pm.register("boom", {"on_scan_start": "on_scan_start",
                                   "on_vuln_found": "on_vuln_found"}, mod)

        async def _run():
            # 不抛 = 通过
            await _pm.dispatch_plugin_event(
                "on_scan_start", target="t", profile="", engine_count=0,
                scan_started_at="x",
            )
            # 后一个钩子照常收到事件（单点异常不得中断派发链）
            await _pm.dispatch_plugin_event("on_vuln_found", target="t",
                                            finding={"id": "F2"})

        asyncio.run(_run())
        assert calls == ["F2"]

    def test_async_hook_is_awaited(self, fresh_pm):
        """异步插件钩子必须被真正 await（契约里的 async 支持不能是空话）。"""
        import asyncio

        calls = []

        async def on_scan_end(target, findings_count, elapsed_seconds, complete):
            calls.append((target, findings_count))

        fresh_pm.register("asyncp", {"on_scan_end": "on_scan_end"},
                          types.SimpleNamespace(on_scan_end=on_scan_end))

        async def _run():
            await _pm.dispatch_plugin_event(
                "on_scan_end", target="t", findings_count=5,
                elapsed_seconds=1.0, complete=False,
            )

        asyncio.run(_run())
        assert calls == [("t", 5)]

    def test_no_registered_hook_is_a_zero_cost_noop(self, fresh_pm):
        """没有插件时派发必须立即返回（不建 task、不碰循环）。"""
        import asyncio

        assert fresh_pm.has_hooks("on_vuln_found") is False

        async def _run():
            await _pm.dispatch_plugin_event("on_vuln_found", target="t", finding={})
            _pm.dispatch_plugin_event_sync("on_vuln_found", target="t", finding={})

        asyncio.run(_run())  # 不抛即通过

    def test_sync_bridge_without_running_loop_skips_instead_of_crashing(self, fresh_pm, monkeypatch):
        """同步上下文且**无**事件循环 → log-and-skip，绝不抛、绝不 asyncio.run()。"""
        calls = []
        fresh_pm.register("fake_plugin", {"on_vuln_found": "on_vuln_found"},
                          _fake_plugin_module(calls))
        mock_logger = MagicMock()
        monkeypatch.setattr(_pm, "logger", mock_logger)

        # 本用例是纯同步函数 ⇒ 当前线程没有运行中的事件循环
        _pm.dispatch_plugin_event_sync("on_vuln_found", target="t", finding={"id": "F3"})

        assert calls == [], "无事件循环时不得同步执行插件钩子"
        assert mock_logger.debug.called, "跳过必须是**可见**的，不能静默失能"

    def test_sync_bridge_with_running_loop_defers_via_task(self, fresh_pm):
        """同步上下文且**有**事件循环 → create_task 异步派发，不阻塞调用方。"""
        import asyncio

        calls = []
        fresh_pm.register("fake_plugin", {"on_vuln_found": "on_vuln_found"},
                          _fake_plugin_module(calls))

        async def _run():
            _pm.dispatch_plugin_event_sync("on_vuln_found", target="t",
                                           finding={"id": "F4"})
            assert calls == [], "create_task 后不得立即同步执行（否则阻塞扫描热路径）"
            await asyncio.sleep(0)   # 让出一次，task 跑完
            return calls

        result = asyncio.run(_run())
        assert result == [("on_vuln_found", {"target": "t", "finding": {"id": "F4"}})]

    def test_contract_violation_warns_but_still_dispatches(self, fresh_pm, monkeypatch):
        """锚点传错字段名 → 记 warning，但**不拦**派发（不静默、不阻断）。"""
        import asyncio

        monkeypatch.setattr(_pm, "_CONTRACT_WARNED", [])
        mock_logger = MagicMock()
        monkeypatch.setattr(_pm, "logger", mock_logger)

        def on_scan_start(target, profile, engine_count, scan_started_at):
            pass

        fresh_pm.register("p", {"on_scan_start": "on_scan_start"},
                          types.SimpleNamespace(on_scan_start=on_scan_start))

        async def _run():
            # 故意漏掉 engine_count / scan_started_at，且 profile 类型错
            await _pm.dispatch_plugin_event("on_scan_start", target="t", profile=123)

        asyncio.run(_run())
        assert mock_logger.warning.called, "契约偏离必须留下可见线索"
        assert any("契约" in str(c) for c in mock_logger.warning.call_args_list)

    def test_unregister_stops_dispatch(self, fresh_pm):
        """卸载后不得再派发（注册/注销配对）。"""
        import asyncio

        calls = []
        fresh_pm.register("fake_plugin", {"on_scan_end": "on_scan_end"},
                          _fake_plugin_module(calls))
        fresh_pm.unregister("fake_plugin")
        assert fresh_pm.has_hooks("on_scan_end") is False

        async def _run():
            await _pm.dispatch_plugin_event(
                "on_scan_end", target="t", findings_count=0,
                elapsed_seconds=0.0, complete=False,
            )

        asyncio.run(_run())
        assert calls == []


class TestPluginEventAnchorsWired:
    """锚点守卫：钉住「3 个扫描链路锚点真的插上了」这一事实。

    背景：派发侧（`dispatch_plugin_event` / `_sync`）早就实现并有契约守卫，
    但 `ai/orchestration/orchestrator.py` 的 3 个调用锚点长期缺失 ⇒ **扫描过程中一个事件都不会产生**。
    `WIRING_DONE.md` 因此把插件派发判为 PARTIAL；本类把「锚点已插」变成机械事实，
    防止再次回退成「能力可用、锚点待插」的静默失能形态。

    用 AST 而非文本 grep：避免把注释/字符串/docstring 里的提及当成真实调用。
    """

    _ORCH = "src/vulnclaw/ai/orchestration/orchestrator.py"
    _EVENTS = ("on_scan_start", "on_vuln_found", "on_scan_end")

    def _dispatch_calls(self):
        import ast

        root = Path(__file__).resolve().parents[1]
        path = root / self._ORCH
        assert path.exists(), f"锚点文件缺失: {path}"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = None
            if isinstance(node.func, ast.Attribute):
                name = node.func.attr
            elif isinstance(node.func, ast.Name):
                name = node.func.id
            if name in ("dispatch_plugin_event", "dispatch_plugin_event_sync"):
                event = node.args[0].value if node.args else None
                found.append((node.lineno, name, event))
        return found, tree

    def test_exactly_three_dispatch_anchors_exist(self):
        """三个锚点，一个不多一个不少（重复派发会让插件收到重复事件）。"""
        found, _ = self._dispatch_calls()
        assert len(found) == 3, f"预期 3 个派发锚点，实得 {len(found)}: {found}"

    def test_each_contract_event_has_exactly_one_anchor(self):
        """契约 v1 的三个事件各自恰好有一个锚点 ⇒ 无遗漏、无重复。"""
        found, _ = self._dispatch_calls()
        events = sorted(e for _, _, e in found if e)
        assert events == sorted(self._EVENTS), f"事件集合不符: {events}"

    def test_sync_bridge_used_only_for_on_vuln_found(self):
        """`_sync` 桥只允许用在同步上下文（`_add_finding`）；async 处必须 await。

        若有人在 async 上下文里误用 `_sync`，事件会被推迟到事件循环空闲后才派发，
        扫描结束时可能还没执行 ⇒ 插件收不到 `on_vuln_found`。
        """
        found, _ = self._dispatch_calls()
        sync = [e for _, fn, e in found if fn == "dispatch_plugin_event_sync"]
        assert sync == ["on_vuln_found"], f"_sync 桥的误用: {sync}"

    def test_anchor_payload_keys_match_contract(self):
        """每个锚点传的关键字参数必须覆盖契约键（防写错字段名 ⇒ 插件永远收到空值）。"""
        import ast

        root = Path(__file__).resolve().parents[1]
        tree = ast.parse((root / self._ORCH).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            if name not in ("dispatch_plugin_event", "dispatch_plugin_event_sync"):
                continue
            event = node.args[0].value if node.args else None
            expected = set(_pm.EVENT_PAYLOAD_V1[event])
            actual = {kw.arg for kw in node.keywords}
            assert expected <= actual, f"{event} 锚点缺键: 缺 {sorted(expected - actual)}，实传 {sorted(actual)}"

    def test_scan_end_complete_comes_from_coverage_ledger(self):
        """`complete` 必须来自覆盖账本真值，**不得**硬编码 True/False。

        硬编码 `True` 会让插件以为「扫全了」而实际被预算截断；
        硬编码 `False` 则让插件永远认为扫描不完整 —— 两者都是伪造事实。
        """
        root = Path(__file__).resolve().parents[1]
        src = (root / self._ORCH).read_text(encoding="utf-8")
        # 2026-11-17: anchor updated to the English comment (comment cleanup
        # translated the plugin-event markers; the anchor ③ semantics are intact).
        anchor3 = src[src.index("Plugin event #3"):]
        anchor3 = anchor3[: anchor3.index("return report") if "return report" in anchor3 else len(anchor3)]
        assert "coverage_verdict" in anchor3 or "get_coverage_ledger" in anchor3, (
            "锚点③ 未从覆盖账本取 complete ⇒ 会伪造扫描完成度"
        )
        assert "complete=True" not in anchor3, "锚点③ 硬编码 complete=True ⇒ 伪造事实"
        assert "complete=False" not in anchor3, "锚点③ 硬编码 complete=False ⇒ 伪造事实"

    def test_scan_end_elapsed_uses_run_level_baseline(self):
        """`elapsed_seconds` 必须用 run() 开场的全程基准，不得借用 report 阶段局部量。

        report 阶段局部量 `_pt` 只覆盖 report 段 ⇒ 会把 report 耗时当成全扫描耗时。
        """
        root = Path(__file__).resolve().parents[1]
        src = (root / self._ORCH).read_text(encoding="utf-8")
        assert "_plugin_scan_t0 = time.monotonic()" in src, "run() 开场缺全程计时基准"
        assert "getattr(self, \"_plugin_scan_t0\"" in src, "锚点③ 未用全程基准（会伪造耗时）"


class TestInstallPluginSecurityPosture:
    """安全姿态：无 digest ⇒ **显式 opt-out**（不是 fail-closed），且对调用方可见。"""

    def test_verify_sha256_without_digest_passes_but_warns_loudly(self, tmp_path, monkeypatch):
        """既有语义（空期望值放行）**保持不变**，但日志必须是 WARNING 而非 debug。

        `logger.debug` 在默认级别下等于不可见 ⇒ 运维永远不知道装了个没校验的插件，
        与本项目「不静默失能」的纪律冲突。`tests/test_sprint1.py:464` 钉住的
        「空期望值 → True」语义在此**保持不变**。
        """
        mock_logger = MagicMock()
        monkeypatch.setattr(_pm, "logger", mock_logger)
        blob = tmp_path / "p.zip"
        blob.write_bytes(b"PK\x03\x04x")

        assert _pm._verify_sha256(str(blob), "") is True
        assert mock_logger.warning.called, "无 digest 放行必须记 warning（此前是 debug ⇒ 不可见）"

    def test_install_plugin_reports_verified_true_when_digest_present(
        self, temp_plugin_dir, mock_github_response
    ):
        """返回值新增 `verified` 键：有 digest 时为 True。"""
        with patch("vulnclaw.core.plugin_market.list_available_plugins",
                   return_value=mock_github_response), \
             patch("vulnclaw.core.plugin_market._download_plugin_zip"), \
             patch("vulnclaw.core.plugin_market._verify_sha256", return_value=True), \
             patch("vulnclaw.core.plugin_market._extract_plugin"), \
             patch("vulnclaw.core.plugin_market._load_plugin_manifest",
                   return_value={"version": "1.0.0", "entry": "main.py",
                                 "hooks": {"on_vuln_found": "x"}}), \
             patch("vulnclaw.core.plugin_market._register_plugin_hooks"), \
             patch("vulnclaw.core.plugin_market._save_installed_manifest"):
            result = install_plugin("slack_notifier", version="1.0.0")

        assert result["success"] is True and result["error"] is None
        assert result["verified"] is True

    def test_install_plugin_reports_verified_false_when_digest_missing(
        self, temp_plugin_dir
    ):
        """上游无 digest（老 release）⇒ `verified=False`，让运维可审计。"""
        no_digest = [{
            "name": "legacy_plugin", "version": "0.1.0", "description": "no digest",
            "sha256": "", "download_url": "https://example.invalid/x.zip",
        }]
        with patch("vulnclaw.core.plugin_market.list_available_plugins",
                   return_value=no_digest), \
             patch("vulnclaw.core.plugin_market._download_plugin_zip"), \
             patch("vulnclaw.core.plugin_market._verify_sha256", return_value=True), \
             patch("vulnclaw.core.plugin_market._extract_plugin"), \
             patch("vulnclaw.core.plugin_market._load_plugin_manifest",
                   return_value={"version": "0.1.0", "entry": "main.py", "hooks": {}}), \
             patch("vulnclaw.core.plugin_market._register_plugin_hooks"), \
             patch("vulnclaw.core.plugin_market._save_installed_manifest"):
            result = install_plugin("legacy_plugin")

        assert result["success"] is True
        assert result["verified"] is False, "无 digest 时必须如实报告未校验"

    def test_already_installed_early_return_reports_verified_none(self, temp_plugin_dir):
        """已安装早退：未重新下载 ⇒ 如实给 None，不得谎报 True。"""
        with patch("vulnclaw.core.plugin_market._load_installed_manifest",
                   return_value={"plugins": {"p1": {"path": str(Path(temp_plugin_dir) / "p1")}}}):
            result = install_plugin("p1")

        assert result["success"] is True
        assert result["error"] == "already_installed"
        assert result["verified"] is None

    def test_local_signature_docstring_states_1_of_5_paths(self):
        """措辞守卫：`_check_local_plugin_signature` 不得再自称整体 fail-closed。

        实测 5 条路径里只有 1 条真 fail-closed（清单存在 + 含该插件 + 签名非空时
        的哈希不匹配），此前 `docs/records/PROJECT_RECORD.md:204` 的
        「SHA256 fail-closed」属过度声明。
        """
        doc = _pm._check_local_plugin_signature.__doc__ or ""
        assert "仅 1/5 路径 fail-closed" in doc, "docstring 必须写明真实覆盖面"


# ============================================================
# 集成测试（需要真实网络，默认跳过）
# ============================================================

@pytest.mark.integration
@pytest.mark.skip(reason="需要真实 GitHub API 网络，手动运行: pytest -m integration")
class TestPluginMarketIntegration:
    """集成测试：真实 GitHub 拉取（手动运行）"""

    @patch("vulnclaw.core.settings.PLUGIN_DIR", "/tmp/vulnclaw_plugins_integration")
    def test_real_install_slack_notifier(self):
        """真实安装 slack_notifier 插件"""
        result = install_plugin("slack_notifier")
        assert result["success"] is True
        assert Path(result["path"]).exists()

        # 清理
        shutil.rmtree(result["path"], ignore_errors=True)

    def test_real_list_plugins(self):
        """真实拉取 GitHub 插件列表"""
        plugins = list_available_plugins()
        assert len(plugins) >= 1
        assert "slack_notifier" in [p["name"] for p in plugins]


# ============================================================
# 运行入口
# ============================================================

if __name__ == "__main__":
    # 快速运行（跳过集成测试）
    pytest.main([__file__, "-v", "-k", "not integration", "--tb=short"])
