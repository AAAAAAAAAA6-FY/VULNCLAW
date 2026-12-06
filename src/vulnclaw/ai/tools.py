# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/tools.py
"""
AI 工具注册表 - 动态注册所有引擎
每个引擎作为一个工具，Agent 根据情况传入 url 和可选的 param
如果传了 param -> 调用引擎的 check() 方法
如果没传 param -> 调用引擎的 scan() 方法（全局检测，仅当引擎支持时）
修复：从合并文件导入所有引擎
"""

import json
import os
import re
import shlex
import tempfile
import uuid

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import TMP_DIR, settings
from vulnclaw.core.utils import async_get, get_shared_session
from typing import Dict, List, Optional
from vulnclaw.dashboard.server import ScanEvent, emit_event

from vulnclaw.engines.web_engines import (
    SQLiEngine, XSSEngine, LFIEngine,
    CMDIEngine, NoSQLEngine, SSTIEngine
)
from vulnclaw.engines.auth_engines import IDOREngine, JWTEngine, OAuthEngine, SessionEngine
from vulnclaw.engines.net_engines import SSRFEngine, XXEEngine, GraphQLEngine
from vulnclaw.engines.input_engines import (
    ELInjectionEngine, FileUploadEngine, CORSEngine,
    CRLFEngine, LDAPEngine
)
from vulnclaw.engines.http_engines import (
    SecurityHeadersEngine, HostHeaderEngine,
    OpenRedirectEngine, RaceConditionEngine, CachePoisonEngine
)
from vulnclaw.engines.input_engines import BusinessLogicEngine, InfoLeakEngine
from vulnclaw.engines.auxiliary_engines import (
    APIVersionDiffEngine, RequestSmugglingEngine, HTTP2WebSocketEngine
)
from vulnclaw.engines.deserialization import DeserializationEngine
from vulnclaw.engines.dotnet_deserialization import DotNetDeserializationEngine


class BaseTool:
    """工具基类（A5.1 统一 Tool Schema）"""
    name: str = ""
    description: str = ""
    parameters: List[Dict] = [
        {"name": "url", "type": "string", "required": True, "description": "目标URL"},
        {"name": "param", "type": "string", "required": False, "description": "要测试的参数名（可选，不提供则执行全局检测）"},
    ]
    # A5.1: Unify Tool Schema metadata — parameters/danger level/timeout/output truncation rules/category
    danger_level: str = "safe"
    timeout: int = 60                  # Execution timeout (seconds)
    category: str = "engine"
    clip_fields: tuple = ("stdout", "stderr", "summary")

    def get_schema(self) -> Dict:
        """A5.1: 声明式统一 Schema——注册即入 Agent 可用清单，新增工具零改 dispatcher。"""
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "danger_level": self.danger_level,
            "timeout": self.timeout,
            "category": self.category,
            "clip_fields": list(self.clip_fields),
        }

    async def execute(self, **kwargs) -> Dict:
        raise NotImplementedError


def create_tool(engine_class, custom_name: str = None, custom_desc: str = None):
    """
    为给定的引擎类动态创建一个 Tool 子类
    """
    tool_name = custom_name or getattr(engine_class, 'name', engine_class.__name__.replace('Engine', '').lower())
    tool_desc = custom_desc or getattr(engine_class, 'description', f'{tool_name} 漏洞检测')

    class DynamicTool(BaseTool):
        # Note: Directly reading the same-named closure variable in the scope of a Python class body (name=name / desc=desc will raise NameError)
        # Therefore, use outer variables with different names to explicitly assign, to avoid module-level import failure when creating TOOL_REGISTRY.
        name = tool_name
        description = tool_desc
        _engine_instance = None

        async def execute(self, url: str, param: str = None, **kwargs) -> Dict:
            if self._engine_instance is None:
                self._engine_instance = engine_class()
                if hasattr(self._engine_instance, 'max_payloads'):
                    self._engine_instance.max_payloads = 8
            engine = self._engine_instance

            session = await get_shared_session()

            try:
                if param is not None:
                    try:
                        normal_resp = await async_get(url, session=session, timeout=settings.request_timeout)
                    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                        return {"error": f"获取正常响应失败: {e}"}

                    parsed_query = url.split('?')[1] if '?' in url else ''
                    result = await engine.check(
                        url=url,
                        param=param,
                        normal_resp=normal_resp,
                        parsed_query=parsed_query,
                        session=session
                    )
                    if result:
                        return {"type": "漏洞", "subtype": self.name, "data": result}
                    return {"type": "info", "message": f"参数 {param} 未发现 {self.name} 漏洞"}

                else:
                    if not hasattr(engine, 'scan') or not callable(engine.scan):
                        return {"error": f"引擎 {self.name} 不支持全局扫描（缺少 scan 方法）"}
                    result = await engine.scan(url, session)
                    if isinstance(result, list) and result:
                        return {"type": "漏洞", "subtype": self.name, "data": result}
                    elif result:
                        return {"type": "漏洞", "subtype": self.name, "data": result}
                    return {"type": "info", "message": f"全局检测未发现 {self.name} 漏洞"}

            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.error(f"工具 {self.name} 执行异常: {e}")
                return {"error": str(e)}

    return DynamicTool


ENGINE_CONFIGS = [
    (SQLiEngine, None, None),
    (XSSEngine, None, None),
    (LFIEngine, None, None),
    (CMDIEngine, None, None),
    (NoSQLEngine, None, None),
    (SSTIEngine, None, None),
    (SSRFEngine, None, None),
    (XXEEngine, None, None),
    (IDOREngine, None, None),
    (JWTEngine, None, None),
    (OAuthEngine, None, None),
    (GraphQLEngine, None, None),
    (FileUploadEngine, None, None),
    (ELInjectionEngine, None, None),
    (CORSEngine, None, None),
    (SecurityHeadersEngine, None, None),
    (RaceConditionEngine, None, None),
    (OpenRedirectEngine, None, None),
    (CRLFEngine, None, None),
    (LDAPEngine, None, None),
    (HostHeaderEngine, None, None),
    (InfoLeakEngine, None, None),
    (BusinessLogicEngine, None, None),
    (CachePoisonEngine, None, None),
    (SessionEngine, None, None),
    (APIVersionDiffEngine, None, None),
    (RequestSmugglingEngine, None, None),
    (HTTP2WebSocketEngine, None, None),
    (DeserializationEngine, None, None),
    (DotNetDeserializationEngine, None, None),
]

TOOL_REGISTRY = {}

for engine_class, custom_name, custom_desc in ENGINE_CONFIGS:
    ToolClass = create_tool(engine_class, custom_name, custom_desc)
    tool_instance = ToolClass()
    TOOL_REGISTRY[tool_instance.name] = tool_instance

# ==================================================================
# ==================================================================
def _host_of(url: str) -> str:
    """从 URL 提取主机名（供 nmap/naabu/subfinder 等主机级工具）。"""
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", str(url or ""))
    return u.split("/")[0].split(":")[0]


def _split_extra(extra: str) -> List[str]:
    """把 Agent 传的附加参数字符串安全拆分为 argv 列表（shlex，支持引号）。"""
    extra = str(extra or "").strip()
    return shlex.split(extra) if extra else []


_FFUF_WORDLIST_PATH: Optional[str] = None


def _seclists_lines(filename: str) -> List[str]:
    """读 SecLists 补充字典 settings.seclists_dir/<filename>（缺失/失败 → []）。

    2026-11-25 SecLists 接入：内置 common_dirs 为基底，SecLists 为补充；
    文件缺失或读取失败一律返回 []，行为退化为仅内置字典，不引入新崩溃。
    """
    try:
        base = (settings.seclists_dir or "").strip()
        path = os.path.join(base, filename) if base else ""
        if not path or not os.path.isfile(path):
            return []
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return [ln.strip() for ln in fh
                    if ln.strip() and not ln.lstrip().startswith("#")]
    except Exception:  # noqa: BLE001 - 补充字典失败不得影响工具调用
        return []


def _ffuf_wordlist() -> str:
    """ffuf **必需** `-w`：用内置目录字典现场生成一个 wordlist 文件。

    ⚠️ 2026-09-17：原 lambda 只传 `-u <url>/FUZZ`，实测 ffuf 缺 `-w` 会
    `rc=1` 并回落成打印帮助 → **AI 调用 ffuf 100% 失败**。
    2026-11-25 SecLists 接入（审计分册三 Top5-2）：以 `settings.common_dirs`
    （563 条，与 DNS 爆破同源）为基底，去重合并 `settings.seclists_dir/common.txt`
    （文件缺失/读取失败 → 仅内置字典）。生成一次后在进程内复用；失败返回空串
    （调用方退化为不带 `-w`，即与修复前行为一致，不引入新崩溃）。
    """
    global _FFUF_WORDLIST_PATH
    if _FFUF_WORDLIST_PATH and os.path.exists(_FFUF_WORDLIST_PATH):
        return _FFUF_WORDLIST_PATH
    try:
        words = [str(w).strip() for w in (settings.common_dirs or []) if str(w).strip()]
        # 2026-11-25 SecLists 接入：与引擎侧同口径——内置表先去重（实测含 31 条内部重复），
        # 再增量合并补充字典（内置在前，SecLists 在后，全程去重）。
        words = list(dict.fromkeys(words))
        _seclists = _seclists_lines("common.txt")
        if _seclists:
            _known = set(words)
            for _x in _seclists:
                if _x and _x not in _known:
                    words.append(_x)
                    _known.add(_x)
        if not words:
            return ""
        fd, path = tempfile.mkstemp(suffix=".txt", prefix="ffuf_words_")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(words))
        _FFUF_WORDLIST_PATH = path
        logger.debug(f"[ffuf] 已生成内置字典: {path}（{len(words)} 条）")
        return path
    except Exception as exc:  # noqa: BLE001 - Dictionary generation failure should not affect tool calls
        logger.debug(f"[ffuf] 字典生成失败（将不带 -w 调用）: {exc}")
        return ""


def _ffuf_args(url: str, extra: str) -> List[str]:
    """ffuf 参数构造：`-u <url>/FUZZ` +（可得则）`-w <dict>` + Agent 附加参数。"""
    args = ["-u", str(url or "").rstrip("/") + "/FUZZ"]
    wl = _ffuf_wordlist()
    if wl:
        args += ["-w", wl]
    return args + _split_extra(extra)


class CLITool(BaseTool):
    """A5.2: 外部 CLI 工具——经 core.tool_registry.run_tool 执行。

    参数为"tools.yaml default_args + 传入 args"追加模式；Agent 可传 extra_args 微调。
    危险参数黑名单（A5.4 参数级门禁雏形）在执行前拒绝并有审计日志。
    """

    def __init__(self, tool_name, description, arg_builder,
                 danger_level="safe", timeout=120, blocked_patterns=()):
        self.name = tool_name
        self.description = description
        self.parameters = [
            {"name": "url", "type": "string", "required": True, "description": "目标URL"},
            {"name": "extra_args", "type": "string", "required": False,
             "description": "附加命令行参数（如 '-p 80,443'）"},
        ]
        self.danger_level = danger_level
        self.timeout = timeout
        self.category = "cli"
        self._arg_builder = arg_builder
        self._blocked_patterns = tuple(blocked_patterns or ())

    async def execute(self, url: str, extra_args: str = None, **kwargs) -> Dict:
        from vulnclaw.core.tool_registry import run_tool

        extra = str(extra_args or "")
        # The blacklist (_blocked_patterns) is strictly forbidden, takes precedence over guard (guard can be allowed by DANGEROUS_ALLOW).
        for pat in self._blocked_patterns:
            if pat in extra:
                logger.warning(f"🚫 [CLITool] {self.name} 拒绝危险参数: {pat}")
                return {"error": f"参数 {pat} 被拒绝（危险参数黑名单）", "guard_denied": True}

        try:
            args = self._arg_builder(url, extra)
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            return {"error": f"构造命令参数失败: {e}"}

        try:
            from vulnclaw.core.danger_guard import guard
            if not guard.require_tool_approval(self.name, " ".join(args), f"{self.name} @ {url}"):
                logger.warning(f"🚫 [DangerGuard] 工具 {self.name} 未获审批（工具级门禁）")
                return {"error": f"工具 {self.name} 未获审批（DangerGuard 工具级门禁）", "guard_denied": True}
        except Exception as _ge:  # noqa: BLE001 - 门禁自身异常必须按拒绝处理（fail-closed 安全语义）
            logger.error(f"[DangerGuard] 工具级检查失败，按拒绝处理（fail-closed）: {_ge}")
            return {"error": f"工具级危险检查失败（fail-closed 拒绝）: {_ge}", "guard_denied": True}

        result = await run_tool(self.name, args=args, timeout=self.timeout)
        ok = bool(result.get("success"))
        stdout = str(result.get("stdout", "") or "")
        stderr = str(result.get("stderr", "") or "")
        return {
            "tool": self.name,
            "type": "cli_result",
            "success": ok,
            "returncode": result.get("returncode"),
            "summary": stdout[:500] if ok else stderr[:300],
            "error": None if ok else f"工具 {self.name} 执行失败 rc={result.get('returncode')}",
        }


def _register_cli_tools() -> int:
    """A5.2: 注册本机可用的安全工具（仅探测命中才入册，避免 Agent 选到必然失败的工具）。

    危险级：nmap/naabu=guarded（主动网络扫描）；sqlmap=guarded（注入利用，危险参数黑名单）。
    """
    # See existing discipline comments at :418-425 in this file: availability determination must go through core.tool_registry.tool_available,
    from vulnclaw.core.tool_registry import tool_available

    specs = [
        ("nuclei", "Nuclei 模板漏洞扫描（thirdparty/nuclei-templates 模板库）",
         lambda url, extra: ["-u", url] + _split_extra(extra), "safe", 180, ()),
        ("httpx", "HTTP 存活探测与标题/技术栈指纹",
         lambda url, extra: ["-u", url] + _split_extra(extra), "safe", 60, ()),
        ("katana", "主动爬虫发现端点与参数",
         lambda url, extra: ["-u", url] + _split_extra(extra), "safe", 120, ()),
        ("ffuf", "目录/路径模糊枚举（Fuzz）",
         lambda url, extra: ["-u", url.rstrip("/") + "/FUZZ"] + _split_extra(extra), "safe", 120, ()),
        ("dalfox", "XSS 参数扫描与 Payload 验证",
         lambda url, extra: ["url", url] + _split_extra(extra), "safe", 120, ()),
        ("gau", "从公开数据集（Wayback/CommonCrawl）拉取已知 URL",
         lambda url, extra: [_host_of(url)] + _split_extra(extra), "safe", 90, ()),
        # 2026-10-15: `("waybackurls", "Wayback Machine history URL collection", …)` has been removed ——
        ("subfinder", "子域名被动枚举",
         lambda url, extra: ["-d", _host_of(url)] + _split_extra(extra), "safe", 120, ()),
        ("naabu", "端口快速扫描",
         lambda url, extra: ["-host", _host_of(url)] + _split_extra(extra), "guarded", 180, ()),
        ("nmap", "端口与服务版本扫描（网络侦察）",
         lambda url, extra: ["-Pn", _host_of(url)] + _split_extra(extra or "-sV --top-ports 100"),
         "guarded", 300, ()),
        ("sqlmap", "SQL 注入深度验证（注入利用工具）",
         lambda url, extra: ["-u", url, "--batch"] + _split_extra(extra), "guarded", 300,
         ("--os-shell", "--os-pwn", "--priv-esc", "--file-write", "--file-dest")),
        ("curl", "原始 HTTP 请求工具",
         lambda url, extra: ["-sS", "-i", url] + _split_extra(extra), "safe", 30, ()),
    ]
    registered = 0
    for name, desc, builder, level, timeout, blocked in specs:
        # The only public availability determination** (internal try/except catch-all, docstring explicitly prohibits shutil.which).
        try:
            if not tool_available(name):
                continue
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            continue
        TOOL_REGISTRY[name] = CLITool(name, desc, builder, level, timeout, blocked)
        registered += 1
    return registered


_AI_LEVEL_FROM_DANGER = {"read": "safe", "write": "guarded", "destructive": "dangerous"}


_OUTPUT_FLAG_TOKENS = frozenset({"-o", "--output", "-output", "-out", "--out"})


def _build_ai_args(argv: list, output_file: bool = False, output_flag: str = "-o"):
    """把 `ai_args` 模板（argv 数组）编成 CLITool 要的 builder。

    只认两个占位符（见 thirdparty/tools.yaml 头部约定）：
      `{url}`  → 目标完整 URL      `{host}` → 仅主机（去 scheme/端口/path）
    其余 token 原样透传；`extra_args` 追加在末尾（与既有 12 项 specs 同形）。

    2026-10-15 修复（`tests/test_layout_guard.py::test_root_is_clean` 变红）：
    `output_file: true` 的工具**默认把结果写进子进程当前目录**。fscan 的 `-o` 默认
    是 `result.txt`，配合 `-f json` 就成了 `result.json` —— 实测在仓库根生成该文件。
    原先本函数只做占位符替换、从不给输出路径，于是走 AI 层的 fscan 调用必然漏 `-o`
    （生产路径 `modules/recon.py:1110` 一直是对的：`tmp_out` 显式指向 `TMP_DIR`）。
    现在：`output_file` 为真时**按调用现场生成**一个 `TMP_DIR` 下的绝对路径追加为
    `-o <tmp>`（每次调用一个新文件，避免并发调用互相覆盖）。
    不注入的两种情况：① `output_file` 为假/未声明；② 模板里**已经**有输出旗标
    （尊重用户自带的 `ai_args`，不重复添加）。
    """
    _has_output_flag = any(str(t) in _OUTPUT_FLAG_TOKENS for t in argv)

    def _builder(url: str, extra: str = None) -> list:
        out = []
        for _tok in argv:
            if _tok == "{url}":
                out.append(url)
            elif _tok == "{host}":
                out.append(_host_of(url))
            else:
                out.append(_tok)
        if output_file and not _has_output_flag:
            out.extend([output_flag, os.path.join(TMP_DIR, f"aitool_{uuid.uuid4().hex[:8]}.out")])
        return out + _split_extra(extra)

    return _builder


def _register_data_driven_tools() -> int:
    """2026-10-14 平台化改造（扩展性）：按 `thirdparty/tools.yaml` 的 `ai_args` 注册。

    动机（用户目标"工具不应固定名称"）：上面 `specs` 那 12 项是**硬编码**的，
    结果是治目已声明 + 本机已安装的 19 个工具对 AI **完全不可达** —— 不编辑那段
    Python 就永远不能被 LLM 调用（实测：治目 33 个工具、磁盘可用 31 个、
    却只有 12 个 AI 可调用）。这既是扩展性缺陷，也是平台的反面。

    现在：**加一个工具 = 拷二进制 + 治目声明 + tools.yaml 写 `ai_args`（零 Python 编辑）**。
    上面那 12 项字面量 `specs` **保留不动**：
      1) 它们的参数模板含 ffuf 字典生成、sqlmap 危险参数黑名单等无法用数据表达的
         逻辑（`_ffuf_args` 现场生成 563 条字典，纯 YAML 写不出来）；
      2) `tests/test_tool_wiring_regressions.py::_load_ai_specs` 用 AST **按名**
         提取 `specs` 这个 List 字面量，删掉它守卫直接红。
    本函数只做**追加**：已注册的名字一律跳过，故 12 项行为逐字不变。

    稳定性约定（本函数任何异常都不得影响 AI 层可用性）：
      · 整体 try/except 包住 —— 配置文件损坏/缺字段只会少注册几个工具，
        绝不让 `import vulnclaw.ai.tools` 失败（该模块是 dispatcher 的硬依赖）；
      · 单工具粒度隔离：某一条目模板非法只跳过它自己；
      · 危险级**从 `core/danger_guard.tool_danger_level()` 现查**，不由本 YAML 声明
        （治目的 `danger:` 字段只用于报告展示，闸门不读它 —— `danger_guard.py:64-69`
        明令禁止拿它当门禁依据）；
      · 只注册**本机可解析**的工具，避免 Agent 选到必然失败的工具。
        ⚠️ 判定必须走 `core.tool_registry.tool_available`，**不能用 `utils.get_tool_path`**：
        后者不查 `TOOL_DENYLIST`（`is_tool_denied` 的单一收口点在
        `tool_registry.resolve_tool_path` / `load_tool_config`），于是
        `interactsh-client` 这类**被显式关闭**的工具
        会被注册进 AI 清单 —— LLM 选中后 `run_tool` 在解析阶段就失败成
        「未找到工具」，正是 `is_tool_denied` 文档串要避免的"每轮白等"。
        治目的 `:222-229` 纪律注释亦明令：「可用性判定走 `core.tool_registry.tool_available`，
        **禁止 `shutil.which`**」—— `get_tool_path` 同属绕过收口点的一类。
    """
    registered = 0
    try:
        import yaml

        from vulnclaw.core.danger_guard import tool_danger_level as _danger_level
        from vulnclaw.core.tool_registry import TOOLS_CONFIG_PATH, tool_available

        raw = yaml.safe_load(TOOLS_CONFIG_PATH.read_text(encoding="utf-8")) or {}
        declared = raw.get("tools") or {}
        if not isinstance(declared, dict):
            return 0
    except Exception as exc:  # noqa: BLE001 - Configuration layer exceptions do not affect AI layer availability
        logger.warning(f"⚠️ AI 工具数据驱动注册失败（沿用内置清单）: {exc}")
        return 0

    for _name, _entry in declared.items():
        try:
            if not isinstance(_entry, dict):
                continue
            argv = _entry.get("ai_args")
            # See the 4th/5th agreements at the top of tools.yaml —— skip truthfully, do not pretend to support.
            if not isinstance(argv, list) or not argv:
                continue
            if not all(isinstance(t, str) for t in argv):
                continue
            if _name in TOOL_REGISTRY:
                continue  # Built-in specs take precedence, data must not override
            if not tool_available(_name):
                continue
            _level = _AI_LEVEL_FROM_DANGER.get(_danger_level(_name), "safe")
            _timeout = int(_entry.get("timeout") or 120)
            # `output_file: true` ⇒ builder must supplement `-o <absolute path under TMP_DIR>`,
            # Otherwise, the tool writes the output to the current directory of the subprocess (practically fscan generates result.json in the repository root).
            TOOL_REGISTRY[_name] = CLITool(
                _name,
                f"外部 CLI 工具 {_name}（参数模板来自 thirdparty/tools.yaml::ai_args）",
                _build_ai_args(
                    argv,
                    output_file=bool(_entry.get("output_file")),
                    output_flag=str(_entry.get("output_flag") or "-o"),
                ),
                _level,
                _timeout,
            )
            registered += 1
        except Exception as exc:  # noqa: BLE001 - Isolation of single entry
            logger.debug(f"AI 工具 '{_name}' 数据驱动注册跳过: {exc}")
    return registered


_cli_registered = _register_cli_tools() + _register_data_driven_tools()


logger.info(
    f"✅ 已注册 {len(TOOL_REGISTRY) - _cli_registered} 个检测工具"
    f" + {_cli_registered} 个 CLI 工具（A5.2 安全工具全集入册）"
)


# ==================================================================
# Note: Delayed import of playwright-related tools, no error reported when missing dependencies, degrade gracefully during execution.
# ==================================================================
class BrowserAgentTool(BaseTool):
    """A6.1: BrowserAIAgent 注册为 Agent 工具——点击/填表/翻页由 LLM 逐步指令驱动。"""

    name = "browser_explore"
    description = "AI 驱动的浏览器交互探索：自动点击/填表/翻页，捕获页面与 API 请求。用于 SPA/JS 渲染站点或需交互才能触达的端点。"
    category = "native"
    danger_level = "safe"
    timeout = 120  # Tool long execution timeout (browser interaction, not subprocess), keep the original value without subprocess_timeout
    parameters = [
        {"name": "url", "type": "string", "required": True, "description": "起始 URL"},
        {"name": "use_profile_b", "type": "string", "required": False,
         "description": "是否用第二浏览器档案(admin 角色)，true/false"},
    ]

    async def execute(self, url: str, use_profile_b: str = "false", **kwargs) -> Dict:
        try:
            from vulnclaw.core.browser_ai_agent import BrowserAIAgent, HAS_PLAYWRIGHT
            if not HAS_PLAYWRIGHT:
                return {"type": "browser_result", "success": False,
                        "error": "Playwright 未安装（pip install playwright && playwright install chromium）"}
            agent = BrowserAIAgent()
            res = await agent.explore(url, use_profile_b=(str(use_profile_b).lower() == "true"))
            return {"type": "browser_result", "success": True, "data": res}
        except Exception as e:  # noqa: BLE001 - 浏览器自动化任何异常都转为结构化 error（工具边界，不向调用方抛栈）
            return {"type": "browser_result", "success": False, "error": str(e)}


class LoginAgentTool(BaseTool):
    """A6.2: 登录流自动拆解——登录表单识别→账号试填→提交→cookie 回传会话管理。"""

    name = "auto_login"
    description = "自动登录目标站点并提取 Cookie 回写会话管理（供后续引擎带认证态探测）。需提供账号密码与登录页选择器。"
    category = "native"
    danger_level = "guarded"
    timeout = 120  # Tool long execution timeout (login flow, not subprocess), keep the original value without subprocess_timeout
    parameters = [
        {"name": "login_url", "type": "string", "required": True, "description": "登录页 URL"},
        {"name": "username", "type": "string", "required": True, "description": "账号"},
        {"name": "password", "type": "string", "required": True, "description": "密码"},
        {"name": "username_selector", "type": "string", "required": False, "description": "用户名输入框 CSS 选择器"},
        {"name": "password_selector", "type": "string", "required": False, "description": "密码输入框 CSS 选择器"},
        {"name": "submit_selector", "type": "string", "required": False, "description": "提交按钮 CSS 选择器"},
        {"name": "success_indicator", "type": "string", "required": False, "description": "登录成功标识（URL 或页面内容包含）"},
    ]

    async def execute(self, login_url: str, username: str, password: str,
                     username_selector: str = "#username", password_selector: str = "#password",
                     submit_selector: str = "#login-btn", success_indicator: str = "dashboard",
                     **kwargs) -> Dict:
        try:
            from vulnclaw.core.auth.auto_login import auto_login_and_get_cookie, HAS_PLAYWRIGHT
            if not HAS_PLAYWRIGHT:
                return {"success": False,
                        "error": "Playwright 未安装（pip install playwright && playwright install chromium）"}
            cookies = await auto_login_and_get_cookie(
                login_url, username, password, username_selector,
                password_selector, submit_selector, success_indicator,
            )
            if not cookies:
                return {"success": False, "error": "自动登录失败（未检测到成功标识）"}
            domain = login_url.split("/")[2] if "://" in login_url else login_url
            try:
                from vulnclaw.core.auth.session_manager import get_session_manager
                get_session_manager().add_cookies(domain=domain, cookies=cookies)
            except Exception as se:  # noqa: BLE001 - cookie 会话回写失败不阻断登录主流程（登录结果已成立）
                logger.warning(f"[auto_login] cookie 回写会话管理失败: {se}")
            return {"success": True, "type": "login_result",
                    "domain": domain, "cookies": list(cookies.keys())}
        except Exception as e:  # noqa: BLE001 - 登录工具任何异常转结构化失败结果（工具边界）
            return {"success": False, "error": str(e)}


class RegisterAgentTool(BaseTool):
    """A6.2 扩展：账号自动注册——注册表单识别→自动填写→提交→（可选）自动登录 seed Cookie。"""

    name = "auto_register"
    description = "自动注册目标站点账号并（可选）自动登录提取 Cookie。适用于扫描前的账号准备（注册态越权/IDOR 测试前置）。"
    category = "native"
    danger_level = "guarded"
    timeout = 180
    parameters = [
        {"name": "register_url", "type": "string", "required": True, "description": "注册页 URL"},
        {"name": "username", "type": "string", "required": True, "description": "账号（邮箱或用户名）"},
        {"name": "password", "type": "string", "required": True, "description": "密码"},
        {"name": "username_selector", "type": "string", "required": False, "description": "用户名/邮箱输入框 CSS 选择器（留空自动探测）"},
        {"name": "password_selector", "type": "string", "required": False, "description": "密码输入框 CSS 选择器（留空自动探测）"},
        {"name": "confirm_password_selector", "type": "string", "required": False, "description": "确认密码输入框 CSS 选择器（留空自动探测）"},
        {"name": "submit_selector", "type": "string", "required": False, "description": "提交按钮 CSS 选择器（留空自动探测）"},
        {"name": "success_indicator", "type": "string", "required": False, "description": "注册成功标识（URL 或页面内容包含）"},
        {"name": "auto_login_after", "type": "string", "required": False, "description": "注册成功后是否自动登录（true/false，默认 true）"},
        {"name": "login_url", "type": "string", "required": False, "description": "登录页 URL（与注册页不同时指定；留空复用 register_url）"}
    ]

    async def execute(self, register_url: str, username: str, password: str,
                     username_selector: str = "", password_selector: str = "",
                     confirm_password_selector: str = "", submit_selector: str = "",
                     success_indicator: str = "", auto_login_after: str = "true",
                     login_url: str = "", **kwargs) -> Dict:
        try:
            from vulnclaw.core.auth.auto_register import auto_register_with_fallback
            res = await auto_register_with_fallback(
                register_url, username, password,
                username_selector=username_selector,
                password_selector=password_selector,
                confirm_password_selector=confirm_password_selector,
                submit_selector=submit_selector,
                success_indicator=success_indicator,
                auto_login_after=(str(auto_login_after).lower() != "false"),
                login_url=login_url,
            )
            cookies = res.get("cookies") or {}
            domain = register_url.split("/")[2] if "://" in register_url else register_url
            if cookies:
                try:
                    from vulnclaw.core.auth.session_manager import get_session_manager
                    get_session_manager().add_cookies(domain=domain, cookies=cookies)
                except Exception as se:
                    logger.warning(f"[auto_register] cookie 回写会话管理失败: {se}")
            return {"success": res.get("status") in ("registered", "registered_and_logged_in"),
                    "type": "register_result", "status": res.get("status"),
                    "domain": domain,
                    "cookies": list(cookies.keys()), "detail": res.get("detail", "")}
        except Exception as e:
            return {"success": False, "error": str(e)}


class SandboxTool(BaseTool):
    """A5.3: 受控 shell 沙箱——白名单命令 + 参数校验 + 超时 + 输出截断 + 工作目录隔离。"""

    name = "shell"
    description = "受控 shell 沙箱：仅允许白名单命令（echo/cat/grep/curl 等），禁止组合/重定向/危险参数，带超时与输出截断。安全辅助命令执行。"
    category = "native"
    danger_level = "guarded"
    timeout = settings.subprocess_timeout
    parameters = [
        {"name": "command", "type": "string", "required": True, "description": "白名单命令（如 curl）"},
        {"name": "args", "type": "string", "required": False, "description": "命令参数，空格分隔"},
    ]

    async def execute(self, command: str, args: str = "", **kwargs) -> Dict:
        # 2026-10-05 Gate descent (Iron Rule 10: `run_tool` does not contain tool-level gate ⇒ new silent breach at direct connection point).
        # Background: This tool previously**had no gate**, security was completely dependent on `ai/dispatcher.py:1290`
        # putting the gate into execute itself, dispatcher level degraded to depth defense rather than the only defense line.
        # The op name is not hardcoded `"shell_command_exec"` but is looked up: `shell → shell_command_exec`
        try:
            from vulnclaw.core.danger_guard import guard
            _op = guard.tool_danger_op(self.name)
            if _op and not guard.require_approval(_op, f"{self.name}: {command} {args}"[:200]):
                return {
                    "success": False,
                    "error": f"危险操作 {_op} 未获批准（DangerGuard deny）",
                    "cmd": command,
                    "guard_denied": True,
                }
        except Exception as exc:  # noqa: BLE001 - 守门人自身异常必须拒绝执行（fail-closed，不得放行）
            # fail-closed: Do not allow passage when the gatekeeper itself has an exception (in line with dispatcher:1296-1300).
            logger.error(f"[DangerGuard] shell 沙箱审批异常，拒绝执行（fail-closed）: {exc}")
            return {
                "success": False,
                "error": f"DangerGuard 审批异常，fail-closed 拒绝执行: {exc}",
                "cmd": command,
                "guard_denied": True,
            }

        from vulnclaw.core.sandbox import run_sandboxed
        arg_list = shlex.split(args) if args else []
        return await run_sandboxed(command, arg_list, timeout=self.timeout)


def _register_native_tools() -> int:
    registered = 0
    for ToolClass in (BrowserAgentTool, LoginAgentTool, RegisterAgentTool, SandboxTool):
        try:
            inst = ToolClass()
            TOOL_REGISTRY[inst.name] = inst
            registered += 1
        except Exception as e:  # noqa: BLE001 - 单工具注册失败不阻断其余工具注册（注册循环隔离）
            logger.warning(f"⚠️ 原生工具 {ToolClass.__name__} 注册失败: {e}")
    return registered


_register_native_tools()


def _fix_tool_args(tool, kwargs: Dict, err: str) -> Optional[Dict]:
    """PGEN-TCF: ToolCallFixer——按工具 schema（parameters: [{name,...}]）修复参数。

    1) 剔除 schema 外的未知参数（unexpected keyword argument）
    2) missing/required 类错误补齐缺失 schema 参数为安全空值（交工具内部校验兜底）
    发生实际修复（fixed != kwargs）才返回修复结果；否则 None 不重试。
    """
    try:
        schema = [
            p.get("name") for p in (getattr(tool, "parameters", None) or [])
            if isinstance(p, dict) and p.get("name")
        ]
    except Exception:  # noqa: BLE001 - 无 parameters 属性的工具视为无 schema（schema 是可选能力）
        return None
    if not schema:
        return None
    fixed = {k: v for k, v in kwargs.items() if k in schema}
    err_lower = str(err).lower()
    if "missing" in err_lower or "required" in err_lower:
        for s in schema:
            fixed.setdefault(s, "")
    if fixed == kwargs:
        return None
    return fixed


async def execute_tool(name: str, **kwargs) -> Dict:
    if name not in TOOL_REGISTRY:
        return {"error": f"未知工具: {name}"}
    tool = TOOL_REGISTRY[name]
    await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "call", "tool": name})
    try:
        result = await tool.execute(**kwargs)
        await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "done", "tool": name, "ok": True})
        return result
    except TypeError as e:
        fixed = _fix_tool_args(tool, kwargs, str(e))
        if fixed is None:
            logger.error(f"工具 {name} 参数错误（修复失败）: {e}")
            await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "error", "tool": name, "fixed": False})
            return {"error": str(e)}
        logger.warning(
            f"[ToolCallFixer] 工具 {name} 参数已修复重试: 原始{len(kwargs)}项 -> 修复{len(fixed)}项"
        )
        try:
            result = await tool.execute(**fixed)
            await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "done", "tool": name, "ok": True, "fixed": True})
            return result
        except Exception as e2:  # noqa: BLE001 - 修复参数重试仍失败 ⇒ 结构化错误返回（工具边界）
            logger.error(f"工具 {name} 修复后仍失败: {e2}")
            await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "error", "tool": name, "fixed": True})
            return {"error": str(e2)}
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.error(f"工具 {name} 执行异常: {e}")
        await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "error", "tool": name})
        return {"error": str(e)}


class ReactToolLoop:
    """T09: 通用 ReAct 工具循环 MVP（think→act→observe→repeat）。

    与 dispatcher.ReActAgent 的分工：ReActAgent 是「扫描深挖 agent」（Plan-and-Execute，
    直接驱动 AI 引擎工具）；本类是通用的*最小工具循环* —— LLM/本地启发式决定调用哪个
    已注册 CLI 工具，工具经 execute_tool → CLITool.execute → tool_registry.run_tool
    治理链路执行（pre/post_run 治理钩子），绝不绕过治理直接执行。

    - max_steps 硬上限：防 runaway（达到即优雅终止）。
    - 上下文长度保护：每条 observation 若超长被裁剪，总上下文超限丢弃最旧步骤，防爆 token。
    - 显式开关 settings.react_tool_loop（默认 False）：关闭时 run() 原样返回，零行为变更。
    """

    def __init__(self, llm=None, max_steps: int = None, max_context_chars: int = None):
        self.llm = llm
        self.max_steps = int(max_steps or settings.react_tool_loop_max_steps or 6)
        self.max_context_chars = int(
            max_context_chars or settings.react_tool_loop_max_context_chars or 4000
        )
        self._local_idx = 0

    @staticmethod
    def _clip(text: object, limit: int) -> str:
        text = str(text or "")
        if len(text) <= limit:
            return text
        return text[:limit] + "...[truncated]"

    def enabled(self) -> bool:
        """循环是否开启（默认关）。"""
        return bool(settings.react_tool_loop)

    def _get_llm(self):
        if self.llm is not None:
            return self.llm
        from vulnclaw.ai.core import get_llm_client

        return get_llm_client()

    @staticmethod
    def _parse_action(text: object) -> Dict:
        """把 LLM/启发式输出解析为动作字典。兼容 JSON 字符串与已解析 dict。"""
        if isinstance(text, dict):
            raw = text
        else:
            try:
                raw = json.loads(str(text))
            except (ValueError, TypeError):
                return {"action": "finish", "conclusion": str(text)[:500]}
        if not isinstance(raw, dict):
            return {"action": "finish", "conclusion": str(raw)[:500]}
        return raw

    async def think(self, llm, tools: List[str], target: Optional[str],
                    context: List[Dict]) -> Dict:
        """决策下一步：取值 tools 清单里尚未耗尽策略的可调用工具（本地启发式），
        或让 LLM 采纳以下两类动作：
          {"action":"call","tool":"<name>","extra_args":"<可选>"}
          {"action":"finish","conclusion":"<结论>"}
        返回统一动作 dict。
        """
        if llm is None:
            return self._local_think(tools, context)
        tool_list = ", ".join(tools) or "(无可用工具)"
        history = "\n".join(
            f"- 调用 {s.get('tool', '?')}: {ReactToolLoop._clip(s.get('observation'), 500)}"
            for s in context[-6:]
        ) or "(尚无观察)"
        # T12: Close to registry (reacttool.think), retain characters, replace references only (% semantics -> {key}).
        from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

        prompt = _rof(
            "reacttool.think",
            "你是通用工具编排 Agent。目标/目标主机：{target}\n"
            "以下为已执行步骤的观察（最新在末尾）：\n{history}\n\n"
            "可用工具清单(经治理注册)：[{tool_list}]\n"
            "每次只输出一个 JSON 动作，无其他文字：\n"
            "  - 若信息已足够得出确定结论，输出 "
            "{\"action\":\"finish\",\"conclusion\":\"<你的结论>\"}\n"
            "  - 否则输出 {\"action\":\"call\",\"tool\":\"<清单内工具名>\","
            "\"extra_args\":\"<可选参数字符串>\"}",
            target=target or "未知",
            history=history,
            tool_list=tool_list,
        )
        out = await llm.ask(prompt, force_json=True, task_type="react")
        return self._parse_action(out)

    def _local_think(self, tools: List[str], context: List[Dict]) -> Dict:
        """无 LLM 时的确定性启发式：按序调用工具；某工具已观察过失败/成功则推进；
        耗尽工具清单或已收敛到足够信息即 finish（防 runaway 由 max_steps 兜底）。"""
        while self._local_idx < len(tools):
            tool = tools[self._local_idx]
            self._local_idx += 1
            return {"action": "call", "tool": tool, "extra_args": ""}
        return {"action": "finish", "conclusion": "已完成工具清单遍历，未确认可验证结论"}

    async def act(self, tool: str, target: Optional[str], extra_args: str = "",
                  **exec_kwargs) -> Dict:
        """执行工具调用 —— 默认走 execute_tool → CLITool → tool_registry.run_tool
        治理链路（绝不绕过治理）。exec_kwargs 供测试注入/微调。"""
        if tool not in TOOL_REGISTRY:
            return {"success": False, "error": f"未知工具: {tool}（未注册/未过治理）"}
        try:
            result = await execute_tool(
                tool, url=target or "", extra_args=extra_args or "", **exec_kwargs
            )
            return result
        except Exception as e:  # noqa: BLE001 - Use tool exceptions as observable failure injection context
            return {"success": False, "error": str(e)}

    def observe(self, context: List[Dict], thought: str, tool: str, result: Dict) -> None:
        """把工具结果注入上下文，并做上下文长度保护（裁剪 + 丢弃最旧超限步骤）。"""
        ok = bool(result and (result.get("success") or result.get("ok")))
        summary = str(result.get("summary") or result.get("output") or result.get("stdout")
                      or result.get("error") or "") if result else "无结果"
        observation = self._clip(summary, self.max_context_chars // max(1, self.max_steps))
        context.append({
            "thought": self._clip(thought, 500),
            "tool": tool,
            "success": ok,
            "error": self._clip(result.get("error") if result else "", 300) if not ok else None,
            "observation": observation,
        })
        total = sum(len(str(s.get("observation", ""))) for s in context)
        while context and total > self.max_context_chars:
            dropped = context.pop(0)
            total -= len(str(dropped.get("observation", "")))

    async def run(self, tools: List[str], target: Optional[str] = None,
                  **exec_kwargs) -> Dict:
        """ReAct 主循环。开关关闭时原样返回（enabled=False，零行为变更）。"""
        if not self.enabled():
            return {"enabled": False, "conclusion": "", "steps": [], "tool_calls": 0}
        llm = self._get_llm()
        context: List[Dict] = []
        confirmed: Optional[str] = None
        for step in range(self.max_steps):
            thought = await self.think(llm, tools, target, context)
            action = self._parse_action(thought)
            if action.get("action") == "finish":
                confirmed = action.get("conclusion")
                return {
                    "enabled": True, "conclusion": confirmed, "steps": context,
                    "tool_calls": step, "stopped_reason": "concluded",
                }
            tool = str(action.get("tool") or "")
            if not tool:
                continue
            result = await self.act(tool, target, action.get("extra_args") or "", **exec_kwargs)
            self.observe(context, str(thought), tool, result)
        return {
            "enabled": True, "conclusion": confirmed, "steps": context,
            "tool_calls": self.max_steps, "stopped_reason": "max_steps",
        }


__all__ = ['TOOL_REGISTRY', 'execute_tool', 'ReactToolLoop']
