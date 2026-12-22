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
import ipaddress
from urllib.parse import urlparse
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.config.settings import settings

DANGEROUS_OPS: Dict[str, str] = {
    "exploit_verify": "对已确认漏洞执行利用验证（发送真实攻击载荷）",
    "blind_repro": "盲复现验证：不看发现者推理/载荷，独立重打目标以压误报（探测级，不提数不提权）",
    "exploit_chain": "执行深度利用链（POC 生成 + 自动利用 + 回连确认）",
    "msf_exploit": "通过 Metasploit RPC 实际执行漏洞利用模块",
    "msf_shell_write": "向已建立的 MSF 会话 shell 写入命令",
    "remote_task_execution": "将本地工具调用委派给远程 AI Agent 执行（远程 Agent 实际发送载荷）",
    "remote_deep_penetrate": "由远程 AI Agent 自主执行单点深度渗透（远程 Agent 实际攻击目标）",
    "privilege_escalation": "尝试权限提升（对已获低权 shell 的目标执行提权验证命令）",
    "shell_command_exec": "执行 shell/终端命令（受控沙箱与终端类工具；白名单含 curl/wget 等出网命令）",
    "db_data_extraction": "对已确认的注入点做数据库结构/数据导出（sqlmap --dbs/--columns/--dump 等拖库动作）",
    "gadget_payload_gen": "生成可直接用于 RCE 的反序列化/内存马载荷（ysoserial 类工具）",
    "active_scan": "对目标发起主动扫描（ZAP/nuclei 类；主动发包但不落地数据）",
}

# ============================================================================
# ============================================================================
# Why this table (G-05 incident, two sets of silent pass-through naming):
#
# **Non-compliant files still only intercept based on `params` blacklist** (otherwise, normal scan of the default profile would be
#
# 1) Declare in `core/data/tool_directory.yaml` (tool governance's sole authoritative source; note that the `danger:`
# field is only used for report display, **gate does not read it**, do not use it as access control basis);
# 2) Any tool that **may cause an impact** must be registered in this table `op` — not registered = compliant mode cannot manage it;
# 4) Do **not** register pure read-only scanning tools (nuclei/katana/EHole/subfinder…), registration is automatically rejected.
TOOL_DANGER_PROFILES: Dict[str, Dict[str, Any]] = {
    "msf": {"op": "msf_exploit", "level": "destructive"},
    "metasploit": {"op": "msf_exploit", "level": "destructive"},
    "msf_payload": {"op": "msf_exploit", "level": "destructive"},
    "exploit": {"op": "msf_exploit", "level": "destructive"},
    "ysoserial": {"op": "gadget_payload_gen", "level": "destructive",
                  "dual_use": True},
    "zap": {"op": "active_scan", "level": "write", "dual_use": True},
    "zap-cli": {"op": "active_scan", "level": "write", "dual_use": True},
    "msfconsole": {"op": "msf_exploit", "level": "destructive",
                   "params": ("-x", "--execute-command")},
    "msf_shell": {"op": "msf_shell_write", "level": "destructive"},
    "meterpreter": {"op": "msf_shell_write", "level": "destructive"},
    "shell": {"op": "shell_command_exec", "level": "write"},
    "sandbox": {"op": "shell_command_exec", "level": "write"},
    "bash": {"op": "shell_command_exec", "level": "write"},
    "cmd": {"op": "shell_command_exec", "level": "write"},
    "powershell": {"op": "shell_command_exec", "level": "write"},
    # (The existing guard `test_tool_param_blacklist` explicitly requires `--batch --dbs` to pass) together killed.
    "sqlmap": {
        "op": "db_data_extraction", "level": "write", "dual_use": True,
        "params": (
            "--os-shell", "--os-cmd", "--os-pwn", "--priv-esc",
            "--file-write", "--file-dest", "--file-read", "--sql-query",
            "--dump",
        ),
    },
    "curl": {"op": "exploit_verify", "level": "write", "dual_use": True,
             "params": ("--upload-file", "--data-binary")},
    "nmap": {"op": "exploit_verify", "level": "read", "dual_use": True,
             "params": ("--script", "-sC")},
    #
    #
    # It is what the docstring L68 says about "substring variants". Must rerun before adding new flags
    #     `tests/test_fscan_integration.py::test_fscan_safe_profile_not_blocked`，
    "fscan": {
        "op": "exploit_verify", "level": "read", "dual_use": True,
        "params": (
            "-rwf", "-rwc", "-rwp", "-rs", "-rf",
            "-rsh",
            "-sc",
            "-win-pe", "-persistence-file",
            "-keylog-output", "-local",
            "-fsh-port", "-start-socks5",
            "-download-url", "-download-path",
            "-hash",
            "-user", "-pwd", "-upf", "-sshkey",
            "-full", "-pocname", "-pocpath",
            "-dns",
        ),
    },
    "burp_intruder": {"op": "exploit_verify", "level": "write", "dual_use": True},
    # ⚠️ If commix is brought back (and cross_verify's CMDi comparison restored) in the future, **must** also
    # restore this line of profile, otherwise the failure "tool name not registered ⇒ COMPLIANCE_MODE cannot manage it" will recur:
    #   "commix": {"op": "exploit_verify", "level": "read", "dual_use": True,
    #              "params": ("--exec", "--exec-cmd", "--os-cmd", "--reverse-shell")},
    #       "nuclei": {"op": "exploit_verify", "level": "write", "dual_use": True,
    #                 "params": ("-w ", "-workflow", "-code", "-payloads", "-exec")},
}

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

# 2026-09-21: Compliance mode interception records (for report "pending review ledger" summary — intercepted = failed verification, must leave a trace).
_COMPLIANCE_LIMIT = 100
_COMPLIANCE_BLOCKS: List[dict] = []


def compliance_blocks() -> List[dict]:
    """读取（并清空）本轮被合规拦下的危险动作清单。"""
    out = list(_COMPLIANCE_BLOCKS)
    del _COMPLIANCE_BLOCKS[:]
    return out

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

        # Distinguish from ordinary deny; otherwise, it cannot be answered later "was it intercepted by compliance or mode".
        _kind = "compliance" if (not allowed and compliance) else "danger"
        record_decision(
            kind=_kind,
            subject=str(op),
            verdict="allowed" if allowed else "denied",
            reason=str(detail or "")[:200],
            mode=str(mode),
        )
    except Exception:  # noqa: BLE001 - Record failure does not affect judgment (governance red line)
        pass


# 2026-10-17: loopback exemption (see require_approval comment).
# Only applies to verification-class ops on LOCAL loopback targets.
_LOOPBACK_OPS = frozenset({"exploit_verify"})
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


def _is_loopback_target(url: str) -> bool:
    """精确判定 detail 里的目标是否为本地回环（G-05 安全收紧）。

    历史实现用 ``("127.", "::1", "localhost", "0.0.0.0")`` 子串匹配，
    ``http://localhost.evil.com`` / ``http://evil.com/?u=127.0.0.1`` 会被误判为
    本地靶场 ⇒ 合规模式下真实利用载荷被放行。这里改为解析 URL 的 hostname 后
    用 ``ipaddress.is_loopback`` 精确判定，域名伪装与查询串注入一律不再豁免。
    """
    text = str(url or "").strip()
    if not text:
        return False
    try:
        parsed = urlparse(text if "://" in text else f"//{text}")
        host = (parsed.hostname or "").strip().lower().strip("[]")
    except ValueError:
        return False
    if not host:
        return False
    # localhost / *.localhost 是 RFC 6761 保留的本地域名，等价回环。
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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
    return _is_loopback_target(_extract_target(detail))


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
            # · Target must be 127.0.0.0/8 / ::1 / localhost (determined by the url in detail)
            # · op must be a verification whitelist (exploit_verify), does not contain msf_shell_write, etc.
            allowed = True
            _log_loopback_exempt(op)
        elif self._compliance:
            allowed = False
            self._log_compliance(op)
            try:
                _COMPLIANCE_BLOCKS.append({"op": str(op), "detail": str(detail)[:200],
                                           "mode": str(self._mode)})
                if len(_COMPLIANCE_BLOCKS) > _COMPLIANCE_LIMIT:
                    del _COMPLIANCE_BLOCKS[:-_COMPLIANCE_LIMIT]
            except Exception:  # noqa: BLE001 - Record failure does not affect judgment
                pass
        elif op in self._allow_list or self._mode == "allow":
            allowed = True
        elif self._mode == "prompt":
            allowed = self._prompt(op, detail)
        else:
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
        except Exception:  # noqa: BLE001 - Log failure does not affect judgment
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
        op = tool_danger_op(tool)
        if op is None and self.is_dangerous(name):
            op = name
        if op is None and hit_param is None:
            return True
        tool_level_danger = op is not None and not bool((profile or {}).get("dual_use"))
        if not tool_level_danger and hit_param is None and not self._compliance:
            return True

        allow_key = f"{name}:{hit_param}" if hit_param else name
        if self._compliance:
            allowed = False
            self._log_compliance(f"{name}:{hit_param or '(工具级)'}")
        elif name in self._allow_list or allow_key in self._allow_list or self._mode == "allow":
            allowed = True
        elif self._mode == "prompt":
            allowed = self._prompt(name, f"{detail or ''} 危险参数={hit_param or '(工具级)'}")
        else:
            allowed = False
        self._audit.append({
            "op": name,
            "danger_op": op,
            "detail": f"{detail} param={hit_param or '(tool-level)'}".strip(),
            "allowed": allowed,
            "mode": self._mode,
        })
        if len(self._audit) > _AUDIT_LIMIT:
            self._audit = self._audit[-_AUDIT_LIMIT:]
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
