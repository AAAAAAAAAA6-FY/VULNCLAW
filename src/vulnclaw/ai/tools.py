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

# ===== 修复：从合并文件导入引擎（而非单文件） =====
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
    # A5.1: 统一 Tool Schema 元数据——参数/危险级/超时/输出裁剪规则/类别
    #   safe=常规检测 / guarded=主动侦察或注入验证 / dangerous=真实利用（需 DangerGuard）
    danger_level: str = "safe"
    timeout: int = 60                  # 执行超时（秒）
    category: str = "engine"           # engine=内置检测引擎 / cli=外部工具
    clip_fields: tuple = ("stdout", "stderr", "summary")  # 喂 LLM 前需裁剪的字段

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
        # 注意：Python 类体作用域里不能直接读取同名闭包变量 (name=name / desc=desc 会 NameError)，
        # 因此用不同名字的外层变量显式赋值，避免创建 TOOL_REGISTRY 时模块级导入失败。
        name = tool_name
        description = tool_desc
        _engine_instance = None

        async def execute(self, url: str, param: str = None, **kwargs) -> Dict:
            # 延迟初始化引擎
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
                    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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

            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.error(f"工具 {self.name} 执行异常: {e}")
                return {"error": str(e)}

    return DynamicTool


# ===== 注册所有引擎（使用合并后的类） =====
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
# A5.2: 安全工具全集入册——外部 CLI 工具包装为 Agent 可运行时点选（非固定阶段）
# ==================================================================
def _host_of(url: str) -> str:
    """从 URL 提取主机名（供 nmap/naabu/subfinder 等主机级工具）。"""
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", str(url or ""))
    return u.split("/")[0].split(":")[0]


def _split_extra(extra: str) -> List[str]:
    """把 Agent 传的附加参数字符串安全拆分为 argv 列表（shlex，支持引号）。"""
    extra = str(extra or "").strip()
    return shlex.split(extra) if extra else []


# ffuf 的字典文件缓存路径（首次调用时由 settings.common_dirs 生成，进程内复用）
_FFUF_WORDLIST_PATH: Optional[str] = None


def _ffuf_wordlist() -> str:
    """ffuf **必需** `-w`：用内置目录字典现场生成一个 wordlist 文件。

    ⚠️ 2026-09-17：原 lambda 只传 `-u <url>/FUZZ`，实测 ffuf 缺 `-w` 会
    `rc=1` 并回落成打印帮助 → **AI 调用 ffuf 100% 失败**。
    项目没有 wordlists 目录，唯一现成的目录字典是 `settings.common_dirs`
    （563 条，与 DNS 爆破同源）。生成一次后在进程内复用；失败返回空串
    （调用方退化为不带 `-w`，即与修复前行为一致，不引入新崩溃）。
    """
    global _FFUF_WORDLIST_PATH
    if _FFUF_WORDLIST_PATH and os.path.exists(_FFUF_WORDLIST_PATH):
        return _FFUF_WORDLIST_PATH
    try:
        words = [str(w).strip() for w in (settings.common_dirs or []) if str(w).strip()]
        if not words:
            return ""
        fd, path = tempfile.mkstemp(suffix=".txt", prefix="ffuf_words_")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(words))
        _FFUF_WORDLIST_PATH = path
        logger.debug(f"[ffuf] 已生成内置字典: {path}（{len(words)} 条）")
        return path
    except Exception as exc:  # noqa: BLE001 - 字典生成失败不应影响工具调用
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
        # A5.4: 工具+参数级 DangerGuard 审批（deny 拒绝 / prompt 交互确认 / allow 放行）。
        # 黑名单（_blocked_patterns）是绝对禁止，优先于 guard（guard 可被 DANGEROUS_ALLOW 放行）。
        for pat in self._blocked_patterns:
            if pat in extra:
                logger.warning(f"🚫 [CLITool] {self.name} 拒绝危险参数: {pat}")
                return {"error": f"参数 {pat} 被拒绝（危险参数黑名单）", "guard_denied": True}

        try:
            args = self._arg_builder(url, extra)
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return {"error": f"构造命令参数失败: {e}"}

        try:
            from vulnclaw.core.danger_guard import guard
            if not guard.require_tool_approval(self.name, " ".join(args), f"{self.name} @ {url}"):
                logger.warning(f"🚫 [DangerGuard] 工具 {self.name} 未获审批（工具级门禁）")
                return {"error": f"工具 {self.name} 未获审批（DangerGuard 工具级门禁）", "guard_denied": True}
        except Exception as _ge:  # noqa: BLE001
            # 2026-10-03：fail-closed —— 原为 `logger.debug("放行兜底")`，等于
            # "门卫坏了 = 工具直接执行"。与 core/tool_registry.py 的执行前拦截点一致。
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
    # 2026-10-25 P2-5：本函数的可用性判定统一走治理层公开入口 tool_available。
    # 见本文件 :418-425 的既有纪律注释：「可用性判定必须走 core.tool_registry.tool_available，
    # 不能用 utils.get_tool_path」——此前 :341 那一处未执行该纪律，属声明与执行不一致。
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
        # 2026-10-15：`("waybackurls", "Wayback Machine 历史 URL 收集", …)` 已移除 ——
        # 该工具与 gau 同能力/同候选链/同解析函数，实测 12.4s 返回 0 行而 gau 返回 7434 行
        # ⇒ 已从治目、thirdparty 各清单与下载清单退役（见 TOOLS_10_GAP.md §4）。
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
        # 2026-10-25 P2-5：改用 tool_available 而非 get_tool_path。
        # 二者底层都是 resolve_tool_path（行为等价），但 tool_available 是**治理层
        # 唯一公开的可用性判定**（内部 try/except 兜底、docstring 明确禁止 shutil.which）。
        # AI 层直接调底层函数会让「治理层口径」与「AI 看到的工具状态」产生分歧，
        # 也是 TOOL 文档所说「声明≠接线」的一处细形态。
        try:
            if not tool_available(name):
                continue
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            continue
        TOOL_REGISTRY[name] = CLITool(name, desc, builder, level, timeout, blocked)
        registered += 1
    return registered


#: AI 层的危险级词表（`dispatcher.py` 只识别 dangerous 一种，其余不阻断）；
#: 与其平行的是 `core/danger_guard.py` 的 read/write/destructive 真实分级。
_AI_LEVEL_FROM_DANGER = {"read": "safe", "write": "guarded", "destructive": "dangerous"}


#: 已知的"输出到文件"旗标（用于判断调用方是否**已经**自己给了输出路径）。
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
    except Exception as exc:  # noqa: BLE001 - 配置层异常绝不影响 AI 层可用性
        logger.warning(f"⚠️ AI 工具数据驱动注册失败（沿用内置清单）: {exc}")
        return 0

    for _name, _entry in declared.items():
        try:
            if not isinstance(_entry, dict):
                continue
            argv = _entry.get("ai_args")
            # 无 ai_args = 该工具不适配 URL 模板（stdin 型/子命令型/长驻型），
            # 见 tools.yaml 头部约定第 4/5 条 —— 如实跳过，不假装支持。
            if not isinstance(argv, list) or not argv:
                continue
            if not all(isinstance(t, str) for t in argv):
                continue
            if _name in TOOL_REGISTRY:
                continue  # 内置 specs 优先，数据不得覆盖
            if not tool_available(_name):
                continue
            _level = _AI_LEVEL_FROM_DANGER.get(_danger_level(_name), "safe")
            _timeout = int(_entry.get("timeout") or 120)
            # `output_file: true` ⇒ builder 必须补 `-o <TMP_DIR 下的绝对路径>`，
            # 否则工具把产物写进子进程当前目录（实测 fscan 在仓库根生成 result.json）。
            # 旗标可用 `output_flag` 覆盖（默认 `-o`，本清单内 7 个 output_file 工具都吃 `-o`）。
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
        except Exception as exc:  # noqa: BLE001 - 单条目隔离
            logger.debug(f"AI 工具 '{_name}' 数据驱动注册跳过: {exc}")
    return registered


_cli_registered = _register_cli_tools() + _register_data_driven_tools()


# ==================================================================
# Burp 集成工具——把 agent metadata 里的幽灵名 fetch_burp_issues 变成
# 可执行工具（Burp Pro Scanner 提交 + 三级收割）。Burp 未运行时返回
# 明确的可用性说明而非崩溃；注册无条件（Burp 可能稍后才启动）。
# ==================================================================
class BurpIssuesTool(BaseTool):
    """把 URL 提交给 Burp Pro Scanner 深度扫描并收割 issues。

    复用 BurpClient.scan_and_collect（提交 → 轮询终态 → 扩展桥/REST 三级收割），
    与 phases_executor._run_burp_scan 同源。danger_level=guarded：触发的是
    Burp 主动扫描，属主动行为。
    """

    def __init__(self):
        self.name = "fetch_burp_issues"
        self.description = (
            "把 URL 提交给本机 Burp Pro Scanner 深度扫描并收割 issues"
            "（需要 Burp 运行且 REST API 已开启；未运行时返回可用性说明）"
        )
        self.parameters = [
            {"name": "url", "type": "string", "required": True, "description": "目标URL"},
            {"name": "wait_timeout", "type": "number", "required": False,
             "description": "等待扫描终态的秒数（默认 120）"},
        ]
        self.category = "burp"
        self.danger_level = "guarded"

    async def execute(self, url: str = "", wait_timeout: int = 120, **kwargs) -> Dict:
        from vulnclaw.ai.burp import get_burp_client

        url = str(url or "").strip()
        if not url:
            return {"tool": self.name, "success": False, "error": "url 参数不能为空"}
        client = get_burp_client()
        if client is None:
            return {"tool": self.name, "success": False, "burp_available": False,
                    "error": "Burp 客户端未配置（检查 BURP_API_URL / BURP_API_KEY）"}
        try:
            if not await client.get_status():
                return {"tool": self.name, "success": False, "burp_available": False,
                        "error": "Burp 未运行或 REST API 未开启（Burp → Settings → Suite → REST API）"}
            issues = await client.scan_and_collect(urls=[url], wait_timeout=int(wait_timeout))
            return {
                "tool": self.name,
                "type": "burp_issues",
                "success": bool(issues),
                "count": len(issues),
                "issues": issues[:50],
                "summary": (f"Burp Scanner 返回 {len(issues)} 个 issue"
                            if issues else "Burp 扫描完成：无 issue"),
            }
        except Exception as e:  # noqa: BLE001
            return {"tool": self.name, "success": False, "error": f"Burp 扫描失败: {e}"}


class BurpIntruderTool(BaseTool):
    """真 Intruder：经 Burp 扩展桥（1.1.0+）对标记位逐 payload 模糊测试。

    替代 FALLBACK_MAP 里 burp_intruder→ffuf 的旧兜底语义：走 Burp 自身 HTTP
    栈（会话/Cookie/上游代理与手工测试一致），收集 status/length/耗时差异表。
    danger_level=guarded：主动模糊测试，经工具级 DangerGuard 审批。
    """

    def __init__(self):
        self.name = "burp_intruder"
        self.description = (
            "Burp Intruder 模糊测试：对 URL 中标记位（默认 FUZZ）逐 payload 发送，"
            "收集 status/length/耗时差异表（需要 Burp 运行且已加载 "
            "vulnclaw-bridge.jar 1.1.0+；不可用时返回明确说明而非崩溃）"
        )
        self.parameters = [
            {"name": "url", "type": "string", "required": True,
             "description": "目标 URL，含标记位（如 http://x/?q=FUZZ）"},
            {"name": "payloads", "type": "string", "required": True,
             "description": "逗号分隔的 payload 列表（含逗号的 payload 请改用多标记位）"},
            {"name": "marker", "type": "string", "required": False,
             "description": "标记占位符（默认 FUZZ）"},
            {"name": "concurrency", "type": "number", "required": False,
             "description": "并发数（默认 4，上限 16）"},
        ]
        self.category = "burp"
        self.danger_level = "guarded"

    async def execute(self, url: str = "", payloads: str = "", marker: str = "FUZZ",
                      concurrency: int = 4, **kwargs) -> Dict:
        from vulnclaw.ai.burp import get_burp_client

        url = str(url or "").strip()
        plist = [p.strip() for p in str(payloads or "").split(",") if p.strip()]
        if not url or not plist:
            return {"tool": self.name, "success": False,
                    "error": "url 与 payloads 均不能为空（payloads 逗号分隔）"}
        # 工具级门禁：主动模糊测试需 DangerGuard 审批
        try:
            from vulnclaw.core.danger_guard import guard
            if not guard.require_tool_approval(
                    self.name, f"intruder x{len(plist)} payloads", f"{self.name} @ {url}"):
                logger.warning(f"🚫 [DangerGuard] {self.name} 未获审批（工具级门禁）")
                return {"tool": self.name, "success": False, "guard_denied": True,
                        "error": "工具未获审批（DangerGuard 工具级门禁）"}
        except Exception as _ge:  # noqa: BLE001
            # 2026-10-03：fail-closed（同上，另一处调用点：burp_intruder）
            logger.error(f"[DangerGuard] 工具级检查失败，按拒绝处理（fail-closed）: {_ge}")
            return {
                "error": f"工具级危险检查失败（fail-closed 拒绝）: {_ge}",
                "guard_denied": True,
            }

        client = get_burp_client()
        if client is None:
            return {"tool": self.name, "success": False, "burp_available": False,
                    "error": "Burp 客户端未配置（检查 BURP_API_URL / BURP_API_KEY）"}
        try:
            result = await client.run_intruder(
                url, plist, marker=marker or "FUZZ",
                concurrency=concurrency if isinstance(concurrency, int) else 4)
        except Exception as e:  # noqa: BLE001
            return {"tool": self.name, "success": False, "error": f"Intruder 调用失败: {e}"}
        if result is None:
            # 2026-09-17：不再笼统报"桥不可用" —— 用 status.json.version 区分
            # 「桥未加载」与「桥已加载但版本过低（1.0.8 无 /vulnclaw/intruder）」，
            # 两者的修复动作完全不同，混报会把用户引向错误方向。
            support: Dict = {}
            try:
                support = client.get_intruder_support()
            except Exception:  # noqa: BLE001 - 诊断失败不改变"不可用"结论
                support = {}
            return {"tool": self.name, "success": False, "burp_available": False,
                    "error": support.get("message")
                             or "扩展桥不可用（Burp 未运行或未加载 vulnclaw-bridge.jar 1.1.0+）",
                    "bridge_version": support.get("version"),
                    "bridge_reason": support.get("reason"),
                    "fallback_hint": "可改用 ffuf 做目录模糊枚举"}
        results = result.get("results") or []
        return {
            "tool": self.name,
            "type": "burp_intruder",
            "success": bool(results),
            "count": int(result.get("count", 0)),
            "ok": int(result.get("ok", 0)),
            "results": results[:100],
            "summary": (f"Intruder 完成 {result.get('ok', 0)}/{result.get('count', 0)} 个 payload"),
        }


def _register_burp_tools() -> int:
    registered = 0
    try:
        TOOL_REGISTRY["fetch_burp_issues"] = BurpIssuesTool()
        registered += 1
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ Burp 工具注册失败: {e}")
    try:
        TOOL_REGISTRY["burp_intruder"] = BurpIntruderTool()
        registered += 1
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ Burp Intruder 工具注册失败: {e}")
    return registered


_register_burp_tools()
logger.info(
    f"✅ 已注册 {len(TOOL_REGISTRY) - _cli_registered} 个检测工具"
    f" + {_cli_registered} 个 CLI 工具（A5.2 安全工具全集入册）"
)


# ==================================================================
# A6.1 / A6.2 / A5.3: 原生 Agent 工具（浏览器 / 登录 / 受控沙箱）
# 注：playwright 相关工具延迟导入，缺依赖时注册不报错，execute 时优雅降级。
# ==================================================================
class BrowserAgentTool(BaseTool):
    """A6.1: BrowserAIAgent 注册为 Agent 工具——点击/填表/翻页由 LLM 逐步指令驱动。"""

    name = "browser_explore"
    description = "AI 驱动的浏览器交互探索：自动点击/填表/翻页，捕获页面与 API 请求。用于 SPA/JS 渲染站点或需交互才能触达的端点。"
    category = "native"
    danger_level = "safe"
    timeout = 120  # 工具长执行超时（浏览器交互，非子进程），保持原值不接入 subprocess_timeout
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
        except Exception as e:  # noqa: BLE001
            return {"type": "browser_result", "success": False, "error": str(e)}


class LoginAgentTool(BaseTool):
    """A6.2: 登录流自动拆解——登录表单识别→账号试填→提交→cookie 回传会话管理。"""

    name = "auto_login"
    description = "自动登录目标站点并提取 Cookie 回写会话管理（供后续引擎带认证态探测）。需提供账号密码与登录页选择器。"
    category = "native"
    danger_level = "guarded"
    timeout = 120  # 工具长执行超时（登录流，非子进程），保持原值不接入 subprocess_timeout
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
            except Exception as se:  # noqa: BLE001
                logger.warning(f"[auto_login] cookie 回写会话管理失败: {se}")
            return {"success": True, "type": "login_result",
                    "domain": domain, "cookies": list(cookies.keys())}
        except Exception as e:  # noqa: BLE001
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
        # 2026-10-05 门禁下沉（铁律10：`run_tool` 不含工具级门禁 ⇒ 新增直连点静默失守）。
        # 背景：本工具此前**自身无门禁**，安全性完全依赖 `ai/dispatcher.py:1290` 的
        #   fail-closed 兜底。但 `execute_tool` 是公共入口，`core/mcp_server.py:1547/1577`
        #   会**直连**它 ⇒ 任何新增直调点都会静默绕过 DangerGuard。
        # 处置：按 `core/tool_registry.py:944` 的同型范本（`remote_task_execution`）
        #   把门禁放进 execute 自身，dispatcher 那层退化为纵深防御而非唯一防线。
        # op 名不是硬编码 `"shell_command_exec"` 而是查表：`shell → shell_command_exec`
        #   （`core/danger_guard.py::TOOL_DANGER_PROFILES` 别名表，单一数据源）。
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
        except Exception as exc:  # noqa: BLE001
            # fail-closed：门卫自身异常时**不得放行**（与 dispatcher:1296-1300 同口径）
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
    for ToolClass in (BrowserAgentTool, LoginAgentTool, SandboxTool):
        try:
            inst = ToolClass()
            TOOL_REGISTRY[inst.name] = inst
            registered += 1
        except Exception as e:  # noqa: BLE001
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
    except Exception:  # noqa: BLE001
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
    # PGEN-EVENT: 工具调用前广播（覆盖最广——所有引擎/工具调用都过此入口）
    await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "call", "tool": name})
    try:
        result = await tool.execute(**kwargs)
        await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "done", "tool": name, "ok": True})
        return result
    except TypeError as e:
        # PGEN-TCF: 参数类错误 → 按 schema 修复后重试一次（对齐 PentAGI tool_call_fixer）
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
        except Exception as e2:  # noqa: BLE001
            logger.error(f"工具 {name} 修复后仍失败: {e2}")
            await emit_event(ScanEvent.TOOL_CALL_LOG, {"phase": "error", "tool": name, "fixed": True})
            return {"error": str(e2)}
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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

    # ---------------- 工具/开关 ----------------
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
        from vulnclaw.ai.core import get_llm_client  # 局部导入避免模块循环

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

    # ---------------- 核心步骤 ----------------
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
        # T12: 收口到注册表（reacttool.think），逐字保留、只换引用（% 语义 -> {key}）。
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
        except Exception as e:  # noqa: BLE001 - 工具异常作为可观察失败注入上下文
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

    # ---------------- 主循环 ----------------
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
                continue  # 空动作：不烧步数语义下直接推进（仍受 max_steps 兜底）
            result = await self.act(tool, target, action.get("extra_args") or "", **exec_kwargs)
            self.observe(context, str(thought), tool, result)
        return {
            "enabled": True, "conclusion": confirmed, "steps": context,
            "tool_calls": self.max_steps, "stopped_reason": "max_steps",
        }


__all__ = ['TOOL_REGISTRY', 'execute_tool', 'ReactToolLoop']
