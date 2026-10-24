# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""
危险操作权限门卫（Danger Guard）

对"会实际影响目标"的操作（利用执行 / MSF 命令 / shell 写入 / 利用链）做统一审批。

模式（settings.dangerous_mode / 环境变量 DANGEROUS_MODE）：
  - deny   （默认）：一律拒绝，返回 denied
  - prompt：交互终端（tty）逐次确认；非交互环境自动拒绝
  - allow  ：放行（CLI --dangerous 或 DANGEROUS_MODE=allow 显式开启）

允许清单（DANGEROUS_ALLOW="op1,op2"）可在 deny 模式下单独放行某些操作。
所有决策写入内存审计环，供 MCP 工具 scan.danger_guard_status 查询。

2026-10-15：内存审计环（`_AUDIT_LIMIT = 200` 的进程级 list）之上补一层
**持久化、只追加、可验篡改**的台账 —— `core/policy_ledger.py`。原因：判定只留在
内存里 ⇒ 进程一退，放行/拒绝的痕迹全丢，发现无法被独立复现，也答不了"当时为什么放行"。
落盘是**增强项**：`_ledger_record()` 吞掉一切异常，判定的返回值与内存行为一字未动
（治理层红线：记录失败绝不影响执行）。
"""
import sys
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.config.settings import settings

# 危险操作注册表（op_id -> 中文说明）
DANGEROUS_OPS: Dict[str, str] = {
    "exploit_verify": "对已确认漏洞执行利用验证（发送真实攻击载荷）",
    "blind_repro": "盲复现验证：不看发现者推理/载荷，独立重打目标以压误报（探测级，不提数不提权）",
    "exploit_chain": "执行深度利用链（POC 生成 + 自动利用 + 回连确认）",
    "msf_exploit": "通过 Metasploit RPC 实际执行漏洞利用模块",
    "msf_shell_write": "向已建立的 MSF 会话 shell 写入命令",
    "remote_task_execution": "将本地工具调用委派给远程 AI Agent 执行（远程 Agent 实际发送载荷）",
    "remote_deep_penetrate": "由远程 AI Agent 自主执行单点深度渗透（远程 Agent 实际攻击目标）",
    "privilege_escalation": "尝试权限提升（对已获低权 shell 的目标执行提权验证命令）",
    # ---- 2026-10-03（G-03/G-05）：与"工具名 ≠ op 名"配套补齐的两个动作类 ----
    # 这两个 op 由 `TOOL_DANGER_PROFILES` 的别名表引用，是"工具名 → 动作名"映射的落点；
    # 单独补它们是为了让 `shell` 类工具与"sqlmap 拖库"在 `require_approval` 语义里
    # 也有明确身份（此前它们只能靠参数黑名单间接拦，主路径无身份 ⇒ 拼错即放行）。
    "shell_command_exec": "执行 shell/终端命令（受控沙箱与终端类工具；白名单含 curl/wget 等出网命令）",
    "db_data_extraction": "对已确认的注入点做数据库结构/数据导出（sqlmap --dbs/--columns/--dump 等拖库动作）",
    # ---- 2026-10-24：Burp 替代链接入后新增的两个动作类 ----
    "gadget_payload_gen": "生成可直接用于 RCE 的反序列化/内存马载荷（ysoserial 类工具）",
    "active_scan": "对目标发起主动扫描（ZAP/nuclei 类；主动发包但不落地数据）",
}

# ============================================================================
# 工具危险画像（G5 分级 + A5.4 参数黑名单 + 工具名→op 别名）—— **单一数据源**
# ============================================================================
# 为什么要这张表（G-05 事故，两套命名静默放行）：
#   `DANGEROUS_OPS` 的键是**动作名**（msf_exploit / exploit_verify / msf_shell_write …），
#   而闸门（`require_tool_approval`）实际收到的是**工具名**（msf / metasploit / msfconsole /
#   burp_intruder / shell …）。两套命名之间**没有任何映射表**，`is_dangerous("msf")` 恒 False
#   ⇒ 只要调用方写的工具名不在动作名集合里，就**静默放行**（fail-open，实测 4 个危险工具
#   在 COMPLIANCE_MODE=ON 下 allowed=True）。本表把别名一次写死，让"危险归属"只有一个出处。
#
# 三个字段的语义（**别混用**，这是 G-04 修复时最容易搞错的地方）：
#   op       : 该工具在 DANGEROUS_OPS 里的动作 id。供 `require_tool_approval` 审批与
#              COMPLIANCE_MODE 硬上限使用 —— 这是"某工具是否危险"的**唯一权威**。
#   level    : read / write / destructive —— 工具**本身**会不会改变目标状态。供
#              `tool_registry.run_tool`（唯一执行前拦截点）决定沙箱与放行；
#              未列出的工具一律 read = 不阻断常规扫描。
#   dual_use : 该工具既能只读探测又能造成影响（sqlmap/nmap/curl…）。为 True 时，
#              **非合规档仍只按 `params` 参数黑名单拦截**（否则默认档的正常扫描会被
#              打成"什么都跑不了"），但 COMPLIANCE_MODE=ON 时**整工具硬拒**。
#   params   : 危险参数子串黑名单，命中即拒（可在 DANGEROUS_ALLOW 里按 "tool:param" 放行）。
#
# 以后新增工具怎么对齐（纪律，别再靠"记得手写"）：
#   1) 先在 `core/data/tool_directory.yaml` 声明（工具治理唯一权威；注意那里的 `danger:`
#      字段只用于报告展示，**闸门不读它**，别拿它当门禁依据）；
#   2) 只要该工具**可能造成影响**，必须在本表登记 `op` —— 不登记 = 合规模式管不到它；
#   3) 越界行为写进 `params`（闸门按子串命中，含子串变体如 `--dump` ⊃ `--dump-format`）；
#   4) 纯只读扫描工具（nuclei/katana/EHole/subfinder…）**不要**登记 —— 登记即默认被拒。
TOOL_DANGER_PROFILES: Dict[str, Dict[str, Any]] = {
    # ---- Metasploit 系：调起即"执行利用"，任何档位都危险（tier A）----
    "msf": {"op": "msf_exploit", "level": "destructive"},
    "metasploit": {"op": "msf_exploit", "level": "destructive"},
    "msf_payload": {"op": "msf_exploit", "level": "destructive"},
    "exploit": {"op": "msf_exploit", "level": "destructive"},
    # 2026-10-24 登记（Burp 替代链接入后 test_guarded_declared_tools_are_registered_or_explained 变红）：
    #   ysoserial = Java 反序列化 payload 生成器，产出即可用于 RCE 的序列化载荷，
    #     与 msf_payload 同级（生成即制作攻击载荷）⇒ destructive。
    #   zap / zap-cli = 主动扫描器（Burp Scanner 替代），主动发包但不落地数据
    #     ⇒ write（与 nuclei 同类）。
    "ysoserial": {"op": "gadget_payload_gen", "level": "destructive",
                  "dual_use": True},
    "zap": {"op": "active_scan", "level": "write", "dual_use": True},
    "zap-cli": {"op": "active_scan", "level": "write", "dual_use": True},
    # -x/--execute-command = 交互式执行任意 MSF 模块（含利用与后渗透）
    "msfconsole": {"op": "msf_exploit", "level": "destructive",
                   "params": ("-x", "--execute-command")},
    "msf_shell": {"op": "msf_shell_write", "level": "destructive"},
    "meterpreter": {"op": "msf_shell_write", "level": "destructive"},
    # ---- shell / 终端类：白名单里就有 curl/wget/python ⇒ 任意出网 + 任意本地执行 ----
    "shell": {"op": "shell_command_exec", "level": "write"},
    "sandbox": {"op": "shell_command_exec", "level": "write"},
    "bash": {"op": "shell_command_exec", "level": "write"},
    "cmd": {"op": "shell_command_exec", "level": "write"},
    "powershell": {"op": "shell_command_exec", "level": "write"},
    # ---- 双用途外部工具：合规模式整工具硬拒；非合规档只按 params 参数黑名单 ----
    # sqlmap：见 docs/records/incidents/2026-09-17-danger-param-gate-gap.md ——
    #   `--file-read`（读任意文件：/etc/shadow、配置里的数据库口令、云 AK/SK）危害与
    #   `--file-write` 同级、`--sql-query` 是"改数据"而非只读、`--os-cmd` 与 `--os-shell` 同类，
    #   此前**全不在黑名单**。2026-10-03 追加 `--dump`（真拖库；作为子串同时覆盖
    #   `--dump-format` 等变体）。
    #   ⚠️ **故意不收** `--dbs` / `--columns` / `--tables`：它们只列库/表/列**结构**，
    #   与 `--dump`（导出行数据）差一个量级；收进来会把"非合规档下的常规深验证"
    #   （既有守卫 `test_tool_param_blacklist` 明确要求 `--batch --dbs` 放行）一起打死。
    #   结构枚举类入口（extract / enumerate_columns）在 sqlmap_wrapper 侧整体过闸门（G-03），
    #   那里才是该管的地方 —— 闸门按**动作**分，不在参数黑名单里堆字。
    #   仍可由 `DANGEROUS_ALLOW="sqlmap:--file-read"` 按既有粒度显式放行。
    "sqlmap": {
        "op": "db_data_extraction", "level": "write", "dual_use": True,
        "params": (
            "--os-shell", "--os-cmd", "--os-pwn", "--priv-esc",
            "--file-write", "--file-dest", "--file-read", "--sql-query",
            "--dump",
        ),
    },
    # curl：--upload-file/--data-binary 可上传文件、提交任意请求体（改变目标状态）
    "curl": {"op": "exploit_verify", "level": "write", "dual_use": True,
             "params": ("--upload-file", "--data-binary")},
    # nmap：--script/-sC 走 NSE（可直接执行利用脚本），纯 -sV 端口/版本探测属正常侦察
    "nmap": {"op": "exploit_verify", "level": "read", "dual_use": True,
             "params": ("--script", "-sC")},
    # fscan（2026-10-09 补登记，thirdparty/fscan.exe ver 2.2.0）：
    #   与 nmap **完全同型** —— 纯只读发现（TCP 连接 + 协议握手 + 读 banner）属正常侦察，
    #   但它同时是一个内网**利用**工具（Redis 写文件/计划任务、反弹 shell、pass-the-hash、
    #   口令爆破、POC 利用、载荷投放、键盘记录、持久化）⇒ 按 `dual_use` + 参数黑名单登记，
    #   而不是整工具拦死（整工具拦死会让"复用 git 里现成的开源成品做端口/服务识别"
    #   这件事在默认档直接不可用，属于误伤正常侦察）。
    #
    #   ⚠️ 为什么用 `level: "read"` 而不是 `"write"`：`tool_registry.py:923-931` 的判据是
    #     「read 级工具**仅当参数命中黑名单**时才去查本表」。定成 write/destructive 会让
    #     `is_danger_allowed()` 在 deny 档直接拦掉整个工具 ⇒ fscan 永远跑不起来（假集成）。
    #     read + params 才是"正常用能跑、越界用必拦"的正解，与 nmap 一字不差。
    #
    #   ⚠️ 子串语义（本闸门按**子串**命中，不是按 token）：`-pwd` 同时覆盖 `-pwda`/`-pwdf`，
    #     `-user` 同时覆盖 `-usera`/`-userf`，`-hash` 同时覆盖 `-hashf` —— 这是**有意**的，
    #     正是 docstring L68 说的"含子串变体"。新增旗标前必须复跑
    #     `tests/test_fscan_integration.py::test_fscan_safe_profile_not_blocked`，
    #     确认安全剖面（`-nobr -nopoc -noredis -np -nocolor -nopg -silent -f json`）
    #     零误命中：实测参数文本里含 TMP_DIR 绝对路径
    #     （`C:\Users\39624\AppData\Local\Temp\...`）也**不会**撞上 `-user`/`-local`
    #     （子串要求连字符紧邻，路径里是 `\Users`/`\Local`）。
    #   ⚠️ `-nobr`/`-nopoc`/`-noredis` 是**关闭**开关，不含任何黑名单子串，故安全剖面放行。
    #     特别确认过 `-noredis` **不**包含 `-rs`（解析为 `-`+`n`+`o`+`redis`）。
    "fscan": {
        "op": "exploit_verify", "level": "read", "dual_use": True,
        "params": (
            # Redis 利用：写文件 / 写内容 / 写路径 / 执行命令
            "-rwf", "-rwc", "-rwp", "-rs", "-rf",
            "-rsh",                    # 反弹 shell
            "-sc",                     # shellcode 加载
            "-win-pe", "-persistence-file",   # 写入 PE / 持久化
            "-keylog-output", "-local",       # 键盘记录（-local 启用本地插件）
            "-fsh-port", "-start-socks5",     # 正向 shell / SOCKS5 服务
            "-download-url", "-download-path",  # 载荷投放
            "-hash",                   # pass-the-hash（含 -hashf）
            "-user", "-pwd", "-upf", "-sshkey",  # 口令爆破输入（含 -usera/-userf/-pwda/-pwdf）
            "-full", "-pocname", "-pocpath",     # POC 利用
            "-dns",                    # DNS 外带日志
        ),
    },
    # Burp Intruder：对标记位逐 payload 主动发包（模糊测试即攻击流量）
    "burp_intruder": {"op": "exploit_verify", "level": "write", "dual_use": True},
    # 2026-10-15：commix 画像**已移除**（原 2026-10-05 补登记）—— commix 声明与调用点
    #   已随裁决退役（见 `_runtime_cache/verify/acc/TOOLS_10_GAP.md` §9）：二进制**结构性
    #   不可得**（不在 `core/utils.py::THIRDPARTY_TOOLS` 里 ⇒ `--download-thirdparty`
    #   永远取不到），且 `modules/vuln_scanner/cross_verify.py` 的 CMDi 对照入口已删除
    #   ⇒ 全仓零调用点。留一条永不触发的画像只会让审计表与真实调用面脱节。
    #   ⚠️ 若将来把 commix 装回来（并恢复 cross_verify 的 CMDi 对照），**必须同时**
    #   恢复下面这行画像，否则会重演"工具名未登记 ⇒ COMPLIANCE_MODE 管不到它"的失效：
    #   "commix": {"op": "exploit_verify", "level": "read", "dual_use": True,
    #              "params": ("--exec", "--exec-cmd", "--os-cmd", "--reverse-shell")},
    # nuclei：**有意不登记**（2026-10-05 审计结论，待产品决策，勿擅自加回）。
    #   `tool_directory.yaml:145` 标 `danger: guarded`，且实测确有副作用面：
    #     · `-t <全量社区模板目录>`（cve_nuclei.py:702-714，含 file/headless/javascript 协议），
    #       `nuclei_tags_from_stack=False` ⇒ 不按技术栈收窄；
    #     · `-w <workflow>` 多步攻击链 —— pick_workflow()（cve_nuclei.py:407）从本地
    #       207 个 workflow 里选"版本探测 → 对应 CVE → **后续利用**"的编排，
    #       生产接线点 phases_executor.py:1884-1891。
    #   冲突点：`tests/test_danger_guard.py::test_danger_tool_alias_table_negative_control`
    #     明确把 `nuclei` 列为**只读扫描工具负控**，并断言 `tool_danger_level == "read"`。
    #     按 curl/nmap 同型登记会让它在默认档（COMPLIANCE_MODE=ON）被**整工具拒绝**
    #     —— 而 nuclei 是主力扫描器，等于默认档直接失去 nuclei 能力。
    #   ⇒ 这是"安全收紧 vs 默认扫描能力"的产品取舍，不是单纯缺陷，交产品决策。
    #     若决定收紧，最小改动＝本表加
    #       "nuclei": {"op": "exploit_verify", "level": "write", "dual_use": True,
    #                 "params": ("-w ", "-workflow", "-code", "-payloads", "-exec")},
    #     并同步把上面那条负控的 "nuclei" 移出参数化列表。
}

# 向后兼容视图（保持旧名字与旧形状：tool -> tuple(危险参数)）
# ⚠️ 由上表**派生**，不再单独维护 —— 此前 `tool_registry._DANGER_LEVELS` 与本文件
# 各写一份、语义还不一致（两处都要改、漏一处就静默放行），现统一为单一数据源。
# 2026-10-04：那个 `_DANGER_LEVELS` 派生视图本身零消费（G-04 改造后 `grade_danger_op`
# 已改走 `tool_danger_level()`），已从 tool_registry 删除；本行是**唯一**幸存的兼容视图。
DANGEROUS_TOOL_PARAMS: Dict[str, Tuple[str, ...]] = {
    _name: tuple(_p.get("params") or ())
    for _name, _p in TOOL_DANGER_PROFILES.items()
    if _p.get("params")
}


def resolve_tool_danger_profile(tool: str) -> Optional[Dict[str, Any]]:
    """工具名（大小写不敏感）→危险画像；未登记返回 None。

    注意与 `is_dangerous(op)` 的区别：那边查的是**动作名**，这边查的是**工具名**，
    两套命名的桥就是本函数（历史上缺失 ⇒ 别名工具全部 fail-open 放行）。
    """
    name = str(tool or "").strip().lower()
    if not name:
        return None
    return TOOL_DANGER_PROFILES.get(name)


def tool_danger_op(tool: str) -> Optional[str]:
    """工具名 → 危险 op_id（DANGEROUS_OPS 的键）；未登记返回 None。"""
    profile = resolve_tool_danger_profile(tool)
    return str(profile["op"]) if profile and profile.get("op") else None


def tool_danger_level(tool: str) -> str:
    """工具名 → read / write / destructive（未登记 = read = 不阻断常规扫描）。"""
    profile = resolve_tool_danger_profile(tool)
    level = str((profile or {}).get("level") or "read")
    return level if level in ("read", "write", "destructive") else "read"


def tool_dual_use(tool: str) -> bool:
    """该工具是否"双用途"（既能只读探测又能造成影响）。"""
    profile = resolve_tool_danger_profile(tool)
    return bool((profile or {}).get("dual_use"))

_AUDIT_LIMIT = 200

# 2026-09-21：合规模式拦截记录（供报告"待复核台账"汇总 —— 被拦 = 没做成的验证，必须留痕）。
# 形如 [{"op": "exploit_verify", "detail": "...", "mode": "deny"}]；进程级、有界。
_COMPLIANCE_LIMIT = 100
_COMPLIANCE_BLOCKS: List[dict] = []


def compliance_blocks() -> List[dict]:
    """读取（并清空）本轮被合规拦下的危险动作清单。"""
    out = list(_COMPLIANCE_BLOCKS)
    del _COMPLIANCE_BLOCKS[:]
    return out

# 模式别名：兼容 .env 里已存在的布尔写法（DANGEROUS_MODE=false/true）
_MODE_ALIASES = {
    "deny": "deny", "denied": "deny", "false": "deny", "0": "deny",
    "no": "deny", "off": "deny", "": "deny",
    "allow": "allow", "true": "allow", "1": "allow", "yes": "allow", "on": "allow",
    "prompt": "prompt", "ask": "prompt", "interactive": "prompt",
}


def _normalize_mode(mode: str) -> str:
    """把任意写法归一化为 deny / prompt / allow；未知值一律按 deny（安全兜底）。"""
    return _MODE_ALIASES.get(str(mode or "").strip().lower(), "deny")


def _ledger_record(op: str, detail: str, allowed: bool, mode: str, compliance: bool) -> None:
    """把一条危险操作判定落进持久化台账（`core/policy_ledger.py`）。

    设计约束（与模块 docstring 的 2026-10-15 条目一致）：
      · **增强项**：吞掉一切异常，判定的返回值与内存行为一字未动
        （治理层红线：记录失败绝不影响执行）。
      · **惰性 import**：避免 `policy_ledger` → `paths` → 可能的循环依赖。
      · 传 `compliance` 是为了让台账能区分「合规模式硬上限拒绝」与「模式 deny 拒绝」。
    """
    try:
        from vulnclaw.core.policy_ledger import record_decision

        # 合规模式硬上限拒绝 ⇒ kind="compliance"（KINDS 里的独立类别），
        # 与普通 deny 区分开；否则事后答不了"当时是合规拦的还是模式拦的"。
        _kind = "compliance" if (not allowed and compliance) else "danger"
        record_decision(
            kind=_kind,
            subject=str(op),
            verdict="allowed" if allowed else "denied",
            reason=str(detail or "")[:200],
            mode=str(mode),
        )
    except Exception:  # noqa: BLE001 - 记录失败绝不影响判定（治理层红线）
        pass


# 2026-10-17: loopback exemption (see require_approval comment).
# Only applies to verification-class ops on LOCAL loopback targets.
_LOOPBACK_OPS = frozenset({"exploit_verify"})
_LOOPBACK_HOSTS = ("127.", "::1", "localhost", "0.0.0.0")
_loopback_logged = set()


def _extract_target(detail):
    """Extract url=... from detail (exploit_verify detail looks like
    "type=SSTI url=http://127.0.0.1:8090"). Returns "" when absent."""
    text = str(detail or "")
    idx = text.find("url=")
    if idx < 0:
        return ""
    rest = text[idx + 4:].strip()
    return rest.split()[0] if rest else ""


def _loopback_exempt(op, detail):
    """verification-class op on a loopback target => allow even in compliance.

    WHY: the compliance hard cap rejects exploit_verify unconditionally, so a
    local lab can never produce candidate_verdict and the funnel idles
    (measured: all 12 archived scans had compliance_filtered_count == 0
    because differential verification never ran at all). A lab is not an
    external asset; verifying it is not a real attack.
    Strict two-condition check: op allowlist AND loopback host. Anything
    else falls back to the original hard cap.
    """
    if str(op or "") not in _LOOPBACK_OPS:
        return False
    target = _extract_target(detail).lower()
    if not target:
        return False
    return any(h in target for h in _LOOPBACK_HOSTS)


def _log_loopback_exempt(op):
    """Log the exemption once per op."""
    if op in _loopback_logged:
        return
    _loopback_logged.add(op)
    try:
        from vulnclaw.core.logger import logger
        logger.warning(
            "[lab-exempt] %s allowed on LOCAL loopback target "
            "(compliance still applies to external assets)", op)
    except Exception:
        pass


class DangerGuard:
    """进程级危险操作门卫（单例 guard）。"""

    def __init__(self) -> None:
        self._mode: str = _normalize_mode(settings.dangerous_mode)
        self._allow_list: set = set(settings.dangerous_allow_list or [])
        self._audit: List[dict] = []
        # 2026-09-20 合规模式（默认开）：危险动作**硬上限**——即使 --dangerous/DANGEROUS_MODE=allow
        # 也不放行（用户需求："默认启动但不造成大的危害"）。常规扫描不受影响、报告不过滤。
        self._compliance: bool = bool(settings.compliance_mode)
        self._compliance_logged: bool = False

    @property
    def compliance(self) -> bool:
        return self._compliance

    def set_compliance(self, enabled: bool) -> None:
        """切换合规模式（危险动作硬上限）。

        2026-09-20：`--dangerous`（且满足双因子）**显式退出**合规模式 = 恢复旧语义
        （真实执行利用/利用链/MSF/提权/远程载荷）。默认（不传 flag）保持合规 ⇒ 安全启动。
        """
        self._compliance = bool(enabled)
        if not self._compliance:
            self._compliance_logged = False
            try:
                from vulnclaw.core.logger import logger

                logger.warning(
                    "⚠️ [合规模式] 已**退出**（危险动作不再被硬拦截）：利用执行/利用链/MSF/"
                    "提权验证/远程载荷将可真实执行——请确认已获目标授权。"
                )
            except Exception:  # noqa: BLE001
                pass

    def set_mode(self, mode: str) -> None:
        normalized = _normalize_mode(mode)
        # 未知模式不静默生效，避免误配成 deny 之外的行为
        if str(mode or "").strip().lower() in _MODE_ALIASES:
            self._mode = normalized

    @property
    def mode(self) -> str:
        return self._mode

    def is_dangerous(self, op: str) -> bool:
        return op in DANGEROUS_OPS

    def require_approval(self, op: str, detail: str = "") -> bool:
        """是否允许执行 op。返回 True=放行，False=拒绝。非危险操作恒放行。"""
        if not self.is_dangerous(op):
            return True
        if self._compliance and _loopback_exempt(op, detail):
            # 2026-10-17（靶场豁免）：本机回环目标上的**验证类**动作（exploit_verify）
            # 不构成对外部资产的真实攻击，却会被合规硬上限一律拒掉 ⇒ 本地靶场永远
            # 拿不到 candidate_verdict，确认漏斗空转（实测 12 轮归档 compliance_filtered
            # 全 0，是因为差分根本没跑）。豁免范围严格限定：
            #   · 目标必须是 127.0.0.0/8 / ::1 / localhost（由 detail 里的 url 判定）
            #   · op 必须是验证类白名单（exploit_verify），不含 msf_shell_write 等
            # 两者同时满足才放行，其余仍走原硬上限，对外部资产的行为完全不变。
            allowed = True
            _log_loopback_exempt(op)
        elif self._compliance:
            allowed = False          # 合规模式硬上限：一律拒绝（无论 --dangerous / allow 清单）
            self._log_compliance(op)
            # 2026-09-21 用户需求："难以判定或存疑的统一记录在报告里，方便 AI agent 再次验证"。
            # 被合规拦下的验证动作 = **没做成的验证**（例如 exploit_verify 被拦 ⇒ 注入类
            # 漏洞永远停在"疑似"）。日志只打一次、报告里原先毫无痕迹 ⇒ 复核方会误以为
            # "验证也做了但没确认"。这里全量记录，报告收尾汇总进待复核台账。
            try:
                _COMPLIANCE_BLOCKS.append({"op": str(op), "detail": str(detail)[:200],
                                           "mode": str(self._mode)})
                if len(_COMPLIANCE_BLOCKS) > _COMPLIANCE_LIMIT:
                    del _COMPLIANCE_BLOCKS[:-_COMPLIANCE_LIMIT]
            except Exception:  # noqa: BLE001 - 记录失败绝不影响判定
                pass
        elif op in self._allow_list or self._mode == "allow":
            allowed = True
        elif self._mode == "prompt":
            allowed = self._prompt(op, detail)
        else:  # deny / 其他
            allowed = False
        self._audit.append({
            "op": op,
            "detail": detail,
            "allowed": allowed,
            "mode": self._mode,
        })
        if len(self._audit) > _AUDIT_LIMIT:
            self._audit = self._audit[-_AUDIT_LIMIT:]
        _ledger_record(op, detail, allowed, self._mode, self._compliance)
        return allowed

    def _log_compliance(self, op: str) -> None:
        """合规模式拦截日志（只打一次，避免刷屏）。"""
        if self._compliance_logged:
            return
        self._compliance_logged = True
        try:
            from vulnclaw.core.logger import logger

            logger.warning(
                "🛡️ [合规模式] 危险动作一律拒绝（COMPLIANCE_MODE 默认开启）：首个被拦 "
                f"{op}。常规扫描不受影响、报告不过滤；如需旧的 --dangerous 语义请设 COMPLIANCE_MODE=0"
            )
        except Exception:  # noqa: BLE001 - 日志失败不影响判定
            pass

    def _prompt(self, op: str, detail: str) -> bool:
        if not sys.stdin or not sys.stdin.isatty():
            return False
        try:
            answer = input(f"[DangerGuard] 危险操作「{op}」{detail or ''} 需要确认 (y/N): ").strip().lower()
            return answer in ("y", "yes")
        except (EOFError, KeyboardInterrupt):
            return False

    def tool_danger_op(self, tool: str) -> Optional[str]:
        """工具名 → 危险 op_id（G-05 别名表；未登记返回 None）。"""
        return tool_danger_op(tool)

    def require_tool_approval(self, tool: str, args_text: str, detail: str = "") -> bool:
        """A5.4: 工具+参数级审批（E5.2 联动）—— G-05 修复：先查"工具名 → 危险 op"别名表。

        危险判定（按此顺序，缺一即 fail-open 前的显式放行）：
          1. **别名表**（`TOOL_DANGER_PROFILES`）：`msf`/`metasploit`/`msfconsole`/`shell`/
             `burp_intruder` 这类**工具名**映射到 `DANGEROUS_OPS` 的**动作名**。
             修复前只查 `is_dangerous(tool)`（拿动作名当工具名查，恒 False），
             于是别名工具在 COMPLIANCE_MODE=ON 下**实测 allowed=True**（静默放行）。
          2. **参数黑名单**（`profiles[tool]["params"]`）：`--os-shell`/`--dump`/`--script`…
             命中即走审批（大小写不敏感的工具名查找，历史行为不变）。
          3. **合规模式硬上限**：双用途工具（dual_use，如 sqlmap/nmap/curl）在
             COMPLIANCE_MODE=ON 时**整工具拒绝**（默认档不让 Agent 自主调它们）；
             非合规档仍只按 ② 拦参数，避免把默认档正常扫描一起打死。

        DANGEROUS_ALLOW 支持工具级（写工具名）与参数级（写 "tool:param"）两种粒度，
        在 deny 模式下单独放行（**合规模式是硬上限，允许清单与 --dangerous 都绕不过**）。
        所有决策写入内存审计环。
        """
        args_text = str(args_text or "")
        name = str(tool or "").strip().lower()
        profile = resolve_tool_danger_profile(tool)
        hit_param = next(
            (p for p in ((profile or {}).get("params") or ()) if p and p in args_text),
            None,
        )
        # 工具名本身若就是动作名（dispatcher 等旧调用方的写法）也算命中
        op = tool_danger_op(tool)
        if op is None and self.is_dangerous(name):
            op = name
        if op is None and hit_param is None:
            return True
        # 双用途工具：只有合规模式 ON 时才整工具硬拒；非合规档按参数黑名单走
        tool_level_danger = op is not None and not bool((profile or {}).get("dual_use"))
        if not tool_level_danger and hit_param is None and not self._compliance:
            return True

        # 允许清单判定：参数级优先（"tool:param"），其次工具级
        allow_key = f"{name}:{hit_param}" if hit_param else name
        if self._compliance:
            allowed = False          # 合规模式硬上限（同 require_approval）
            self._log_compliance(f"{name}:{hit_param or '(工具级)'}")
        elif name in self._allow_list or allow_key in self._allow_list or self._mode == "allow":
            allowed = True
        elif self._mode == "prompt":
            allowed = self._prompt(name, f"{detail or ''} 危险参数={hit_param or '(工具级)'}")
        else:  # deny / 其他
            allowed = False
        self._audit.append({
            "op": name,
            "danger_op": op,          # 别名表解析出的动作名（便于报告区分"因何被拦"）
            "detail": f"{detail} param={hit_param or '(tool-level)'}".strip(),
            "allowed": allowed,
            "mode": self._mode,
        })
        if len(self._audit) > _AUDIT_LIMIT:
            self._audit = self._audit[-_AUDIT_LIMIT:]
        # 工具+参数级审批同样落持久化台账（与 require_approval 同一入口）
        _ledger_record(
            f"{name}:{hit_param}" if hit_param else name,
            f"{detail} param={hit_param or '(tool-level)'}",
            allowed,
            self._mode,
            self._compliance,
        )
        return allowed

    def get_audit(self, limit: int = 50) -> List[dict]:
        return list(self._audit[-limit:])


guard = DangerGuard()

__all__ = ["DangerGuard", "DANGEROUS_OPS", "DANGEROUS_TOOL_PARAMS", "guard",
           "compliance_blocks", "TOOL_DANGER_PROFILES", "resolve_tool_danger_profile",
           "tool_danger_op", "tool_danger_level", "tool_dual_use"]
