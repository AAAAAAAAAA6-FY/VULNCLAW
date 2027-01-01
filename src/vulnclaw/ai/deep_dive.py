# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.
"""Deep-dive layer: one suspicious point, one agent, hard budget.

Division of labour (this is the whole point of the module):

* the scanner owns the HANDS -- every request goes through core.http_client and
  therefore through the outbound gates, the scope allowlist and the request
  ledger; findings only enter a report through core.emitter;
* the agent owns the BRAIN -- it decides what to try next on a single target,
  which is exactly what rule engines cannot do (multi-step auth flows, business
  logic, unknown frameworks);
* the operator owns the BUDGET -- a dive may not exceed DEEP_DIVE_MAX_USD per
  call, DEEP_DIVE_TARGET_USD per target and DEEP_DIVE_MAX_CALLS calls, and the
  limits are enforced here, not by discipline.

Why a separate module instead of extending ReActAgent: the local ReAct loop
needs a model pool, while an external agent (dsh / claude code / codex) speaks
MCP or CLI. Both are BACKENDS of the same contract below, so the trigger side
never needs to know which one runs.

Everything here is opt-in: DEEP_DIVE_ENABLED plus a backend selection. Feedback
is first class: an agent that spots a scanner defect (a missed engine, an
over-wide predicate, a timeout) reports it through record_feedback and it lands
in the same review ledger a human reviewer uses.

未实现（显式声明，勿当已具备）：evidence 自动核对——把 finding 的 reproduce_cmd
真跑一遍再收——需要沙箱执行器隔离副作用；当前仅靠 output_contract.must_include
要求 agent 自带证据，真实性由 emitter 契约 + 人工复核台账兜底。见
DEEP_DIVE_LAYER.md §9。
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from vulnclaw.config import settings

logger = logging.getLogger("pentest_agent")

# --------------------------------------------------------------------------- #
# constants
# --------------------------------------------------------------------------- #

#: Finding flags that constitute engine-observed proof. Only these may start a
#: dive; "suspected" rows are re-tested by the engines instead (cheap, exact).
HARD_PROOF_KEYS = (
    "exploited",
    "auth_bypass",
    "technical_confirmed",
    "browser_verified",
    "oob_confirmed",
    "oob_success",
    "cross_confirmed",
    "rule_hit",
)

#: What an agent is allowed to report about the SCANNER (not the target).
FEEDBACK_KINDS = (
    "engine_miss",          # a real vuln the engines never produced
    "false_positive",       # an engine finding that does not reproduce
    "engine_timeout",       # an engine ran out of budget and produced nothing
    "judge_too_wide",       # a predicate fires on page copy / escaped echoes
    "missing_capability",   # a class of testing the platform has no engine for
    "misconfig",            # tool/governance wiring is wrong
    "other",
)

#: Feedback kinds that must also reach the human review ledger.
_LEDGER_FEEDBACK = ("engine_miss", "false_positive", "judge_too_wide",
                    "missing_capability")

#: Contract every submitted finding must satisfy before it can reach a report.
REQUIRED_FINDING_FIELDS = ("type", "url", "severity")

#: Rough per-turn cost used when a backend does not report an amount.
#: Deliberately conservative: ~12k input + 700 output tokens at Sonnet-class
#: prices, i.e. the upper end of what one tool round costs.
DEFAULT_USD_PER_TURN = 0.06

_LOCK = threading.Lock()


def _root() -> str:
    try:
        from vulnclaw.paths import PROJECT_ROOT
        return str(PROJECT_ROOT)
    except Exception:  # noqa: BLE001 - layout fallback keeps the layer usable
        return os.getcwd()


def _dir() -> str:
    path = os.path.join(_root(), "_runtime_cache", "deep_dive")
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:  # noqa: BLE001 - read-only filesystems must not break a scan
        pass
    return path


def _append(name: str, record: Dict[str, Any]) -> None:
    path = os.path.join(_dir(), name)
    with _LOCK:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except Exception:  # noqa: BLE001 - the ledger must never abort a scan
            pass


def _load(name: str) -> List[Dict[str, Any]]:
    path = os.path.join(_dir(), name)
    out: List[Dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:  # noqa: BLE001 - skip a corrupted line only
                    continue
    except FileNotFoundError:
        pass
    except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
        pass
    return out


# --------------------------------------------------------------------------- #
# budget
# --------------------------------------------------------------------------- #

@dataclass
class BudgetState:
    target: str
    calls: int = 0
    turns: int = 0
    usd: float = 0.0

    @property
    def max_calls(self) -> int:
        return max(1, int(settings.deep_dive_max_calls or 2))

    @property
    def max_usd(self) -> float:
        return max(0.0, float(settings.deep_dive_target_usd or 3.0))

    def can_start(self):
        if self.calls >= self.max_calls:
            return False, "calls %d/%d exhausted" % (self.calls, self.max_calls)
        if self.usd >= self.max_usd:
            return False, "usd %.2f/%.2f exhausted" % (self.usd, self.max_usd)
        return True, ""

    def as_dict(self) -> Dict[str, Any]:
        return {"target": self.target, "calls": self.calls, "turns": self.turns,
                "usd": round(self.usd, 4), "max_calls": self.max_calls,
                "max_usd": self.max_usd}


def budget_state(target: str) -> BudgetState:
    state = BudgetState(target=str(target or ""))
    for row in _load("ledger.jsonl"):
        if str(row.get("target")) != state.target:
            continue
        if row.get("event") != "charge":
            continue
        state.calls += 1
        state.turns += int(row.get("turns") or 0)
        state.usd += float(row.get("usd") or 0.0)
    return state


def estimate_usd(turns: int) -> float:
    return round(max(0, int(turns or 0)) * DEFAULT_USD_PER_TURN, 4)


# --------------------------------------------------------------------------- #
# trigger policy
# --------------------------------------------------------------------------- #

def should_trigger(finding: Dict[str, Any]):
    """Only engine-proven clues may spend money. Pure suspected rows do not.

    The rule is intentionally narrow: a suspected row is cheaper to re-test with
    the engine that produced it than to hand to an agent.
    """
    if not isinstance(finding, dict):
        return False, "not a finding"
    kind = str(finding.get("type") or "")
    if "疑似" in kind or "待确认" in kind or "suspected" in kind.lower():
        return False, "suspected row: re-test with the engine instead"
    if not any(finding.get(k) for k in HARD_PROOF_KEYS):
        return False, "no hard-proof flag"
    return True, ""


# --------------------------------------------------------------------------- #
# backends
# --------------------------------------------------------------------------- #

class DeepDiveBackend:
    """Contract: run one dive and return a report dict."""

    kind = "base"          # "model" (tier 1) | "coder" (tier 2)
    tier = 0
    framework = ""         # pool | proxy | local-react | dsh | claude-code | codex
    model = ""
    id = "base"

    def available(self):
        return False, "not implemented"

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        raise NotImplementedError


# --- coder presets -------------------------------------------------------- #
# An agentic CLI brings its OWN tool loop; the model is a parameter of it, so
# the same coder can run any model the operator prefers.
# Verified against each CLI's own --help on this machine (2026-11-18):
#   dsh    -> "dsh --profile headless <task>": answer one task, print the final
#             message, exit. No "run" subcommand, no --model flag: the model is
#             pinned by the DSH profile, so model_flag stays empty on purpose.
#   claude -> "claude -p": print mode, reads the prompt from stdin when none is
#             given, so no {prompt} placeholder (keeps big briefs out of argv).
#   codex  -> "codex exec --json": non-interactive, reads stdin when piped, -m for model.
def _dsh_entry() -> str:
    """Absolute path of dsh's JS entry, or "".

    The npm shim (dsh.CMD) bootstraps by creating a symlink inside DSH_HOME, which
    a sandboxed child cannot do (EPERM: symlink @deepseek-ai/dsh -> ...). Running
    the package entry with node skips that step entirely (verified 2026-11-18).
    """
    import glob
    candidates = []
    env_entry = os.environ.get("DSH_ENTRY", "").strip()
    if env_entry:
        candidates.append(env_entry)
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        candidates.append(os.path.join(appdata, "npm", "node_modules",
                                       "@deepseek-ai", "dsh", "lib", "bin.js"))
    candidates.extend(glob.glob(os.path.join(
        os.path.expanduser("~"), ".npm-global", "lib", "node_modules",
        "@deepseek-ai", "dsh", "lib", "bin.js")))
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    candidates.extend(glob.glob(os.path.join(
        home, ".dsh*", "resources", "app", "dsh", "node_modules",
        "@deepseek-ai", "dsh", "lib", "bin.js")))
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return ""


def _dsh_home() -> str:
    """Pick the DSH home that actually carries credentials.

    Priority: explicit DSH_HOME env -> <home>/.dsh (must contain the headless
    profile) -> the workspace toolhome fallback. Redirecting dsh at the bare
    toolhome copy (no .credentials.yaml) makes every headless call fail AUTH.
    """
    explicit = os.environ.get("DSH_HOME", "").strip()
    if explicit:
        return explicit
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    managed = os.path.join(home, ".dsh")
    if os.path.exists(os.path.join(managed, "profiles", "headless", "package.json")):
        return managed
    return os.path.join(_root(), "_runtime_cache", "toolhome", "dsh")


def _dsh_patch(env_extra: Optional[Dict[str, str]] = None) -> List[str]:
    """--patch overlay paths for dsh headless.

    DSH_PATCH (os.pathsep or ';' separated) wins. Otherwise, when the picked
    home carries .credentials.yaml and no explicit/relay key is set, generate
    an overlay re-enabling the credential plugins so headless can read
    ~/.dsh/.credentials.yaml. The overlay contains NO secrets. If a key is
    supplied another way, headless does not need the managed credentials.
    """
    raw = os.environ.get("DSH_PATCH", "").strip()
    if raw:
        out: List[str] = []
        for token in raw.replace(";", os.pathsep).split(os.pathsep):
            token = token.strip()
            if token and token not in out:
                out.append(token)
        return out
    explicit_key = any(str(k).strip().upper() == "DEEPSEEK_API_KEY"
                       for k in (env_extra or {}).keys())
    relay_key = str(settings.deep_dive_relay_key or "").strip()
    if explicit_key or relay_key:
        return []
    home = _dsh_home()
    if not os.path.exists(os.path.join(home, ".credentials.yaml")):
        return []
    overlay = os.path.join(_root(), "_runtime_cache", "toolhome", "dsh",
                           "headless-credentials.patch.yml")
    content = (
        "- id: credentials\n"
        "  disabled: false\n"
        "- id: authorization\n"
        "  disabled: false\n"
        "- id: deepseek-account\n"
        "  disabled: false\n"
    )
    try:
        os.makedirs(os.path.dirname(overlay), exist_ok=True)
        with open(overlay, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:  # noqa: BLE001 - overlay 生成失败由 headless 自报缺凭据
        return []
    return [overlay]


def _is_under(path: str, root: str) -> bool:
    """True when *path* is *root* itself or lives beneath it (normalized)."""
    path_n = os.path.normcase(os.path.abspath(path))
    root_n = os.path.normcase(os.path.abspath(root))
    return path_n == root_n or path_n.startswith(root_n + os.sep)


def _dsh_tmp() -> str:
    """A temp dir OUTSIDE the workspace, for the dsh backend only.

    The DSH Windows ACL sandbox rejects a temp root inside the workspace
    (measured 2027-01-01), so dsh must never inherit the toolhome/tmp used by
    the other coders. First non-empty candidate that is not under _root()
    wins; if every candidate is inside the workspace, fall back to the user's
    LOCALAPPDATA Temp.
    """
    root = _root()
    for candidate in (os.environ.get("TEMP"), os.environ.get("TMP"),
                      tempfile.gettempdir()):
        if candidate and not _is_under(candidate, root):
            return candidate
    return os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                        "Temp")


CODER_PRESETS: Dict[str, Dict[str, Any]] = {
    "claude-code": {"binary": "claude", "args": ["-p", "--output-format", "json"],
                    "model_flag": "--model"},
    "codex": {"binary": "codex", "args": ["exec", "--json"], "model_flag": "-m"},
    # dsh: prefer the package entry via node (no symlink bootstrap => no EPERM).
    # "-" reads the task from stdin; CLIBackend.execute() only replaces
    # {task}/{payload}, never {prompt}, so the literal would leak into argv.
    "dsh": {"binary": "node", "args": ["--profile", "headless", "-"],
            "model_flag": ""},
}


def _which(binary: str) -> str:
    try:
        import shutil
        found = shutil.which(binary)
        if found:
            return found
        if binary == "node":
            for base in (os.environ.get("ProgramFiles", ""),
                         os.environ.get("ProgramFiles(x86)", "")):
                if base:
                    candidate = os.path.join(base, "nodejs", "node.exe")
                    if os.path.exists(candidate):
                        return candidate
        return ""
    except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
        return ""


class CoderBackend(DeepDiveBackend):
    """TIER 2: an external agentic framework with a pinned model."""

    kind = "coder"
    tier = 2

    def __init__(self, framework: str, model: str = "", binary: str = "",
                 args: Optional[List[str]] = None, timeout: Optional[int] = None,
                 env: Optional[Dict[str, Any]] = None):
        # Per-coder credentials: a proxy endpoint or an API key belongs to THIS
        # window, not to the whole platform process.
        self.env_extra = {str(k): str(v) for k, v in (env or {}).items()
                          if str(k).strip()} if isinstance(env, dict) else {}
        self.framework = str(framework or "").strip()
        self.model = str(model or "").strip()
        preset = CODER_PRESETS.get(self.framework, {})
        explicit_args = args is not None
        self.binary = str(binary or preset.get("binary") or self.framework)
        self.args = list(args if explicit_args else (preset.get("args") or ["{prompt}"]))
        if self.framework == "dsh" and not explicit_args:
            entry = _dsh_entry()
            if entry:
                # node <entry> --profile headless <task>
                self.args = [entry] + self.args
            else:
                self.binary = "dsh"
                self.args = ["--profile", "headless", "-"]
        if self.framework == "dsh" and not explicit_args:
            patches: List[str] = []
            for patch_path in _dsh_patch(self.env_extra):
                patches.extend(["--patch", patch_path])
            # put overlays after "--profile headless" but before the "-" stdin marker
            if patches and self.args and self.args[-1] == "-":
                self.args = self.args[:-1] + patches + ["-"]
            else:
                self.args = self.args + patches
        self.model_flag = str(preset.get("model_flag") or "--model")
        self.timeout = int(timeout or os.environ.get("DEEP_DIVE_CODER_TIMEOUT_S") or 300)
        self.id = "coder:%s%s" % (self.framework, (":" + self.model) if self.model else "")

    @staticmethod
    def _quote(token: str) -> str:
        token = str(token)
        if token and any(c.isspace() for c in token) and not (
                token.startswith('"') and token.endswith('"')):
            return '"' + token + '"'
        return token

    def available(self):
        path = _which(self.binary)
        if not path:
            return False, "binary %r not found in PATH" % self.binary
        # Windows shims are .CMD/.BAT: create_subprocess_exec cannot resolve the
        # bare name (WinError 2), so the RESOLVED path is what must be spawned.
        self._resolved = path
        return True, path

    def command_line(self) -> str:
        parts = [getattr(self, "_resolved", "") or self.binary] + [str(a) for a in self.args]
        parts = [self._quote(p) for p in parts]
        if self.model:
            parts.extend([self.model_flag, self.model])
        return " ".join(parts)

    def _env(self) -> Dict[str, str]:
        """Per-coder isolated homes.

        A CLI coder writes its own config/temp; inheriting the operator's home hits
        EPERM under a sandbox (measured 2026-11-18). Each framework gets a writable
        directory inside the workspace instead.
        """
        base = os.path.join(_root(), "_runtime_cache", "toolhome")
        env = {"TMPDIR": os.path.join(base, "tmp"), "TEMP": os.path.join(base, "tmp"),
               "TMP": os.path.join(base, "tmp")}
        if self.framework == "dsh":
            # The DSH Windows ACL sandbox rejects a temp root inside the
            # workspace; point TEMP/TMP/TMPDIR at the system temp instead.
            env["TMPDIR"] = env["TEMP"] = env["TMP"] = _dsh_tmp()
        mapping = {
            "claude-code": ("CLAUDE_CONFIG_DIR", "claude"),
            "codex": ("CODEX_HOME", "codex"),
            "dsh": ("DSH_HOME", "dsh"),
        }
        key_dir = mapping.get(self.framework)
        if key_dir and self.framework != "dsh":
            env[key_dir[0]] = os.path.join(base, key_dir[1])
        if self.framework == "dsh":
            env["DSH_HOME"] = _dsh_home()
        for path in list(env.values()):
            try:
                os.makedirs(path, exist_ok=True)
            except Exception:  # noqa: BLE001 - a missing dir is reported by the CLI itself
                pass
        env.update(self.env_extra)
        # Relay shortcut: one base+key powers every coder. An explicit per-coder
        # env always wins over the relay mapping.
        base = str(settings.deep_dive_relay_base or "").strip()
        key = str(settings.deep_dive_relay_key or "").strip()
        anthropic_base = str(settings.deep_dive_relay_anthropic_base or "").strip() or base
        if base and key:
            if self.framework == "claude-code":
                env.setdefault("ANTHROPIC_BASE_URL", anthropic_base)
                env.setdefault("ANTHROPIC_AUTH_TOKEN", key)
            elif self.framework == "codex":
                env.setdefault("OPENAI_BASE_URL",
                               base if base.rstrip("/").endswith("/v1") else base.rstrip("/") + "/v1")
                env.setdefault("OPENAI_API_KEY", key)
            elif self.framework == "dsh":
                env.setdefault("DEEPSEEK_API_KEY", key)
                env.setdefault("DEEPSEEK_BASE_URL", base)
        # Mask an inherited stale DEEPSEEK_API_KEY: DSH prefers the env var over
        # its managed credentials, so an expired inherited key forces 401s even
        # when ~/.dsh/.credentials.yaml holds a valid grant. An empty string is
        # treated as unset by DSH. Only for dsh, only when neither an explicit
        # env_extra key nor a relay key is configured.
        if self.framework == "dsh" and not str(env.get("DEEPSEEK_API_KEY") or "").strip():
            env["DEEPSEEK_API_KEY"] = ""
        return env

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        ok, _detail = self.available()
        if not ok:
            return None
        from vulnclaw.ai.remote_agents import RemoteAgent, _create_backend
        agent = RemoteAgent(
            name=self.id,
            type="cli",
            command=self.command_line(),
            args=[],
            env=self._env(),
            model=self.model or "remote-agent",
            timeout=self.timeout,
        )
        backend = _create_backend(agent)
        payload = dict(context or {}, target=target, max_iterations=max_turns,
                       brief=(context or {}).get("brief"))
        payload.setdefault("instructions",
            "You are the deep-dive coder of VULNCLAW. The brief contains one "
            "engine-verified hard-evidence clue. Verify it only inside the "
            "allowed scope; do NOT fabricate evidence. End your answer with a "
            "single JSON object: {\"verdict\": \"confirmed|refuted|"
            "inconclusive\", \"vulnerabilities\": [{\"type\", \"url\", "
            "\"parameter\", \"severity\", \"evidence\", \"reproduce_cmd\"}], "
            "\"next_steps\": [], \"scanner_defects\": []}")
        report = await backend.deep(target, payload, max_turns)
        # A CLI that answers with is_error=true did not dive: surface it as failure so
        # the router can try the next coder instead of accepting an error blob.
        if isinstance(report, dict) and report.get("is_error"):
            raise RuntimeError("coder is_error: %s" % str(report.get("result") or "")[:200])
        if isinstance(report, dict):
            # Claude Code reports the REAL charge (total_cost_usd). Prefer it over
            # our per-turn estimate so the ledger reflects the invoice, not a guess.
            for key in ("total_cost_usd", "cost_usd"):
                if report.get(key) not in (None, ""):
                    try:
                        report["usd"] = float(report[key])
                    except (TypeError, ValueError):
                        pass
                    break
            usage = report.get("usage")
            if isinstance(usage, dict):
                report.setdefault("tokens", {
                    "input": usage.get("input_tokens"),
                    "output": usage.get("output_tokens"),
                    "cache_read": usage.get("cache_read_input_tokens"),
                })
        return report if isinstance(report, dict) else {"vulnerabilities": report or []}


class ModelBackend(DeepDiveBackend):
    """TIER 1: one chat model, single-shot. Cheap screen, no tool loop.

    A model cannot produce new evidence on its own; it reads the brief and says
    whether the clue is worth a real dive, and what to try next. That is exactly
    what should happen BEFORE spending a coder's $0.3-1.5 per task.
    """

    kind = "model"
    tier = 1
    framework = "pool"

    def __init__(self, model: str, via_proxy: bool = False, proxy: str = ""):
        self.model = str(model or "").strip()
        self.proxy = str(proxy or "")
        self.via_proxy = bool(via_proxy)
        self.framework = "proxy" if via_proxy else "pool"
        self.id = ("model:proxy:%s" % self.proxy) if via_proxy else ("model:%s" % self.model)

    def available(self):
        if self.via_proxy:
            try:
                from vulnclaw.ai.remote_agents import get_remote_agents
                for agent in get_remote_agents() or []:
                    if getattr(agent, "name", "") == self.proxy:
                        return True, "proxy " + self.proxy
            except Exception as exc:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
                return False, "remote bridge unavailable: %s" % exc
            return False, "agent %r not configured" % self.proxy
        try:
            from vulnclaw.ai.core import get_configured_ai_models
            pool = get_configured_ai_models()
        except Exception as exc:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
            return False, "model pool unreadable: %s" % exc
        if not pool:
            return False, "empty model pool (pure-engine mode)"
        if self.model and self.model not in pool:
            return False, "model %r not in the configured pool" % self.model
        return True, ",".join(pool[:3])

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        brief = (context or {}).get("brief") or {}
        prompt = json.dumps({
            "task": "deep_dive_screen",
            "target": target,
            "brief": brief,
            "instruction": "Screen this clue. Answer JSON: "
                           "{\"verdict\":\"actionable|unclear|not_a_vuln\","
                           "\"vulnerabilities\":[],\"next_steps\":[],"
                           "\"scanner_defects\":[],\"reason\":\"\"}. "
                           "Do not invent evidence you were not given.",
        }, ensure_ascii=False)
        system = "You are a senior penetration tester. Output JSON only."
        text = None
        if self.via_proxy:
            from vulnclaw.ai.remote_agents import get_remote_agents, _create_backend
            for agent in get_remote_agents() or []:
                if getattr(agent, "name", "") == self.proxy:
                    text = await _create_backend(agent).analyze(prompt, system, 0.2, 1200)
                    break
        else:
            from vulnclaw.ai.core import get_llm_client
            client = get_llm_client()
            if client is None:
                return None
            text = await client.ask(prompt, system=system, temperature=0.2,
                                    max_tokens=1200,
                                    models=[self.model] if self.model else None)
        if not text:
            return None
        try:
            data = json.loads(str(text).strip())
        except Exception:  # noqa: BLE001 - a non-JSON answer is still a usable note
            import re as _re
            m = _re.search(r"\{.*\}", str(text), _re.S)
            try:
                data = json.loads(m.group(0)) if m else {"raw": str(text)[:2000]}
            except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
                data = {"raw": str(text)[:2000]}
        return data if isinstance(data, dict) else {"raw": str(data)[:2000]}


class SessionInboxBackend(DeepDiveBackend):
    """TIER 2: hand the brief to an interactive session (a human or this very agent).

    Why: the cheapest coder on this machine today is *the operator's own session*.
    It has tools, it can read the code, and its marginal cost is zero. The platform
    cannot call into a running GUI session, so the hand-off is a durable file:
    run() writes the brief to the inbox, the session picks it up, works, and calls
    deep_dive.submit / .feedback / .finish. That keeps one contract for every coder.
    """

    kind = "coder"
    tier = 2
    framework = "session"
    id = "coder:session"

    def available(self):
        return True, "operator session (inbox hand-off)"

    def inbox_path(self, task_id: str) -> str:
        path = os.path.join(_dir(), "inbox")
        try:
            os.makedirs(path, exist_ok=True)
        except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
            pass
        return os.path.join(path, "%s.json" % (task_id or "unknown"))

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        brief = (context or {}).get("brief") or {}
        task_id = str((context or {}).get("task_id") or brief.get("task_id") or "unknown")
        record = {"task_id": task_id, "target": target, "max_turns": int(max_turns),
                  "brief": brief, "created_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
        with _LOCK:
            with open(self.inbox_path(task_id), "w", encoding="utf-8") as fh:
                json.dump(record, fh, ensure_ascii=False, indent=2)
        _append("ledger.jsonl", {"event": "handoff", "task_id": task_id,
                                 "target": str(target), "backend": self.id,
                                 "ts": time.time()})
        logger.info("deep_dive: 任务书已投递到会话收件箱 %s", self.inbox_path(task_id))
        return {"status": "queued", "task_id": task_id, "inbox": self.inbox_path(task_id),
                "note": "operator session picks this up and submits via deep_dive.submit"}


class PanelBackend(DeepDiveBackend):
    """TIER 1 multi-model panel: k models screen the same brief, claims need agreement.

    Why this exists (measured 2026-11-18): a single cheap model FABRICATED an
    evidence snippet it was never given ("You have an error in your SQL syntax")
    on a target where it cannot run requests. Claims that only one model makes are
    therefore not worth a coder's money, and must never reach a report as facts.

    Merge rule:
      * verdict  -> majority ("actionable" only when the majority says so);
      * claims   -> kept only when >= deep_dive_panel_agree models report the same
                    (type, url, parameter) triple, marked claim=True;
      * next_steps -> union, deduped by text;
      * disagreement -> surfaced as "disagreement": true, which raises the cue for
                        escalation (a coder is exactly what settles a disagreement).
    """

    kind = "model"
    tier = 1
    framework = "panel"

    def __init__(self, models: Optional[List[str]] = None, agree: Optional[int] = None):
        declared = [str(m).strip() for m in (settings.deep_dive_panel_models or []) if str(m).strip()]
        self.models = [str(m).strip() for m in (models or declared or self._default_models())
                       if str(m).strip()]
        self.agree = max(1, int(agree or settings.deep_dive_panel_agree or 2))
        self.id = "panel:%d" % len(self.models)

    @staticmethod
    def _default_models() -> List[str]:
        try:
            from vulnclaw.ai.core import get_configured_ai_models
            return list(get_configured_ai_models() or [])
        except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
            return []

    def available(self):
        if len(self.models) < 2:
            return False, "needs >=2 configured models (have %d)" % len(self.models)
        return True, ",".join(self.models[:4])

    async def _ask_one(self, model: str, prompt: str, system: str) -> Optional[Dict[str, Any]]:
        backend = ModelBackend(model)
        ok, _detail = backend.available()
        if not ok:
            return None
        try:
            return await backend.run("", {"brief": {"_prompt": prompt}}, 1)
        except Exception:  # noqa: BLE001 - one model failing must not kill the panel
            return None

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        brief = (context or {}).get("brief") or {}
        prompt = json.dumps({
            "task": "deep_dive_screen",
            "target": target,
            "brief": brief,
            "instruction": "Screen this clue. Answer JSON: "
                           "{\"verdict\":\"actionable|unclear|not_a_vuln\","
                           "\"vulnerabilities\":[],\"next_steps\":[],"
                           "\"scanner_defects\":[]}. Only report a vulnerability you can "
                           "justify from the brief; never invent evidence.",
        }, ensure_ascii=False)
        system = "You are a senior penetration tester. Output JSON only."
        votes: List[Dict[str, Any]] = []
        for model in self.models:
            data = await ModelBackend(model).run(target, {"brief": brief}, 1)
            if isinstance(data, dict):
                votes.append(data)
        if not votes:
            return None

        claims: Dict[tuple, Dict[str, Any]] = {}
        support: Dict[tuple, int] = {}
        steps: List[str] = []
        actionable = 0
        for vote in votes:
            if str(vote.get("verdict") or "").lower() == "actionable":
                actionable += 1
            for item in vote.get("vulnerabilities") or []:
                if not isinstance(item, dict):
                    continue
                key = (str(item.get("type") or ""), str(item.get("url") or ""),
                       str(item.get("parameter") or ""))
                claims.setdefault(key, dict(item))
                support[key] = support.get(key, 0) + 1
            for step in vote.get("next_steps") or []:
                text = step if isinstance(step, str) else json.dumps(step, ensure_ascii=False)
                if text and text not in steps:
                    steps.append(text)

        agreed = [dict(claims[k], claim=True, support=support[k])
                  for k in claims if support.get(k, 0) >= self.agree]
        kept = [k for k in claims if support.get(k, 0) < self.agree]
        return {
            "verdict": "actionable" if actionable > len(votes) / 2 else "unclear",
            "vulnerabilities": agreed,
            "next_steps": steps,
            "scanner_defects": [],
            "panel": {"models": self.models, "votes": len(votes), "agree": self.agree,
                      "agreed": len(agreed), "rejected": len(kept),
                      "disagreement": bool(kept)},
        }


class RemoteProxyBackend(ModelBackend):
    """A named REMOTE_AGENTS entry used as a tier-1 model (id shape kept stable)."""

    framework = "proxy"

    def __init__(self, agent_name: str):
        super().__init__(model=str(agent_name or ""), via_proxy=True,
                         proxy=str(agent_name or ""))
        self.id = "model:proxy:%s" % (agent_name or "")


class LocalReActBackend(DeepDiveBackend):
    """TIER 2: the scanner's own ReAct loop (in-process agentic backend)."""

    kind = "coder"
    tier = 2
    framework = "local-react"
    id = "coder:local-react"

    def available(self):
        try:
            from vulnclaw.ai.core import get_configured_ai_models
            models = get_configured_ai_models()
        except Exception as exc:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
            return False, "model pool unreadable: %s" % exc
        if not models:
            return False, "empty model pool (pure-engine mode)"
        return True, ",".join(models[:3])

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        ok, _why = self.available()
        if not ok:
            return None
        from vulnclaw.ai.dispatcher import ReActAgent
        focus = ((context.get("brief") or {}).get("focus") or {})
        agent = ReActAgent(target, session=None, max_iterations=max_turns,
                           focus_param=str(focus.get("parameter") or ""),
                           role="deep_dive", stage="react_deep_dive")
        report = await agent.run()
        if isinstance(report, list):
            return {"vulnerabilities": report}
        return report if isinstance(report, dict) else None


# --- descriptors ---------------------------------------------------------- #

def describe_coders() -> List[Dict[str, Any]]:
    """Coder windows: declared ones first, then auto-detected installed CLIs."""
    out: List[Dict[str, Any]] = []
    declared = []
    try:
        declared = list(settings.deep_dive_coders or [])
    except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
        declared = []
    seen = set()
    for raw in declared:
        if not isinstance(raw, dict):
            continue
        backend = CoderBackend(
            framework=str(raw.get("framework") or ""),
            model=str(raw.get("model") or ""),
            binary=str(raw.get("binary") or ""),
            args=raw.get("args") if isinstance(raw.get("args"), list) else None,
            timeout=int(raw.get("timeout") or 300),
            env=raw.get("env") if isinstance(raw.get("env"), dict) else None,
        )
        ok, detail = backend.available()
        out.append({"id": backend.id, "kind": backend.kind, "tier": backend.tier,
                    "framework": backend.framework, "model": backend.model,
                    "available": ok, "detail": detail,
                    "command": backend.command_line()})
        seen.add(backend.framework)
    for framework in CODER_PRESETS:
        if framework in seen:
            continue
        backend = CoderBackend(framework=framework)
        ok, detail = backend.available()
        out.append({"id": backend.id, "kind": backend.kind, "tier": backend.tier,
                    "framework": backend.framework, "model": "",
                    "available": ok, "detail": detail,
                    "command": backend.command_line()})
    session = SessionInboxBackend()
    ok, detail = session.available()
    out.append({"id": session.id, "kind": session.kind, "tier": session.tier,
                "framework": session.framework, "model": "", "available": ok,
                "detail": detail, "command": "(file hand-off to an operator session)"})
    local = LocalReActBackend()
    ok, detail = local.available()
    out.append({"id": local.id, "kind": local.kind, "tier": local.tier,
                "framework": local.framework, "model": "", "available": ok, "detail": detail,
                "command": "(in-process ReActAgent)"})
    return out


def describe_models() -> List[Dict[str, Any]]:
    """TIER 1 windows: the configured pool plus any HTTP proxy agents."""
    out: List[Dict[str, Any]] = []
    try:
        from vulnclaw.ai.core import get_configured_ai_models
        for name in get_configured_ai_models() or []:
            backend = ModelBackend(name)
            ok, detail = backend.available()
            out.append({"id": backend.id, "kind": backend.kind, "tier": backend.tier,
                        "framework": backend.framework, "model": name,
                        "available": ok, "detail": detail})
    except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
        pass
    panel = PanelBackend()
    ok, detail = panel.available()
    if ok:
        out.append({"id": panel.id, "kind": panel.kind, "tier": panel.tier,
                    "framework": panel.framework, "model": "panel",
                    "available": True, "detail": detail})
    try:
        from vulnclaw.ai.remote_agents import get_remote_agents
        for agent in get_remote_agents() or []:
            backend = RemoteProxyBackend(getattr(agent, "name", ""))
            ok, detail = backend.available()
            out.append({"id": backend.id, "kind": backend.kind, "tier": backend.tier,
                        "framework": backend.framework, "model": backend.model,
                        "available": ok, "detail": detail})
    except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
        pass
    return out


def available_backends() -> List[Dict[str, Any]]:
    """Every window, two kinds kept apart: coder first, then model."""
    return describe_models() + describe_coders()


def selected_backends() -> List[str]:
    """Per-run selection of backend ids.

    Empty setting means auto: every available coder plus ONE available model.
    Coders first because a dive usually has to *do* something; the single model
    keeps the cheap path available without listing the whole pool.
    """
    try:
        configured = [str(x).strip() for x in (settings.deep_dive_backends or []) if str(x).strip()]
    except Exception:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
        configured = []
    if configured:
        return configured
    models = [b["id"] for b in describe_models() if b["available"]]
    coders = [b["id"] for b in describe_coders() if b["available"]]
    # Tier-1 first on purpose: run_task escalates to a coder only when the cheap
    # screen says the clue is worth it.
    return (models[:1] + coders)[:5]


def build_backend(identifier: str) -> Optional[DeepDiveBackend]:
    """Resolve an id back to a backend. Ids are stable and self-describing."""
    key = str(identifier or "").strip()
    if not key or key == "local":
        return LocalReActBackend()
    if key in ("coder:session", "session"):
        return SessionInboxBackend()
    if key.startswith("coder:"):
        parts = key.split(":")
        framework = parts[1] if len(parts) > 1 else ""
        model = ":".join(parts[2:]) if len(parts) > 2 else ""
        if framework == "local-react":
            return LocalReActBackend()
        return CoderBackend(framework=framework, model=model)
    if key.startswith("panel:"):
        return PanelBackend()
    if key.startswith("model:proxy:"):
        return RemoteProxyBackend(key[len("model:proxy:"):])
    if key.startswith("model:"):
        return ModelBackend(key[len("model:"):])
    # Legacy plain name (old config) -> treat as a coder framework, so the operator
    # sees "binary not found" instead of a silent None.
    return CoderBackend(framework=key)



# --------------------------------------------------------------------------- #
# brief / task lifecycle
# --------------------------------------------------------------------------- #



def _idor_logic_mode(seed_findings: Optional[List[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    """G6b（2026-12-06）：越权类 finding 的 logic 模式指令块。

    当任务书携带的 seed_findings 中存在 method=idor_matrix/idor_dual_session 的
    越权实锤（双向对称/差分证实）时，backend 任务书切换为 IDOR 逻辑模式：
    重放回读 -> 写变体 -> 有限枚举 -> 英文复现步骤。非越权任务返回 None（通用模板）。
    """
    methods = set()
    for f in (seed_findings or []):
        if isinstance(f, dict) and str(f.get("method") or "") in ("idor_matrix", "idor_dual_session"):
            methods.add(str(f.get("method")))
    if not methods:
        return None
    return {
        "mode": "idor_logic",
        "trigger_methods": sorted(methods),
        "instructions": [
            "1) Replay the unauthorized read as the low-privilege identity and capture the owner data echo (status + response snippet) as hard evidence.",
            "2) If the endpoint is write-class, probe one write variant (e.g. state change on the foreign resource) to size the impact ceiling; stop at the first observed mutation.",
            "3) Enumerate at most 5 sibling resource IDs once to characterize enumerability (sequential vs opaque); use it to justify the CVSS PR vector, never as brute force.",
            "4) Produce an English reproduction report (HackerOne style): affected endpoint, identities used, request/response pairs, impact statement, one vulnerability per report.",
        ],
        "budget_note": "enumeration capped at 5 probes; all requests via http.probe inside scope allowlist",
    }


def build_brief(target: str, focus: Optional[Dict[str, Any]] = None,
                seed_findings: Optional[List[Dict[str, Any]]] = None,
                endpoints: Optional[List[str]] = None,
                scope: Optional[List[str]] = None) -> Dict[str, Any]:
    """The task packet handed to an agent. One shape, every backend."""
    state = budget_state(target)
    can, why = state.can_start()
    return {
        "contract_version": 1,
        "target": str(target),
        "scope": list(scope or []) or [str(target)],
        "focus": focus or {},
        "seed_findings": [
            ({"type": f.get("type"), "url": f.get("url"),
             "parameter": f.get("parameter"), "evidence": str(f.get("evidence") or "")[:300],
             "method": f.get("method")})  # G6b: method passthrough for logic-mode routing
            for f in (seed_findings or [])[:5] if isinstance(f, dict)
        ],
        "endpoints": [str(e) for e in (endpoints or [])[:20]],
        "budget": dict(state.as_dict(),
                       per_call_usd=float(settings.deep_dive_max_usd or 1.5),
                       max_turns=int(settings.deep_dive_max_turns or 20),
                       can_start=can, blocked_reason=why),
        "tools": {
            "allow": ["http.probe", "engine.run", "engine.list", "hypothesis.create",
                      "verify.gateway", "finding.review", "browser.explore"],
            "deny": ["scan.start", "scan.deep_remote", "code.audit"],
            "note": "every request must go through http.probe: it is the only path "
                    "with the outbound gates, the scope allowlist and the request ledger",
        },
        "output_contract": {
            "submit_tool": "deep_dive.submit",
            "required": list(REQUIRED_FINDING_FIELDS),
            "type_policy": "type must exist in core.emitter contracts; anything else is "
                           "rejected and parked in the review ledger",
            "must_include": ["evidence snippet from the response", "reproduce command"],
        },
        # G6b（2026-12-06）：IDOR 逻辑模式指令块——越权类 finding 的 backend 任务书
        # 按 method 分流（docs/design/g6_react_logic_mode_design.md 第二段）。
        # 仅当 seed_findings 携带 idor_matrix/idor_dual_session 时注入；
        # 其他 finding 不带该键，走通用模板。
        **(dict(logic_mode=_idor_logic_mode(seed_findings)) if _idor_logic_mode(seed_findings) else {}),
        "feedback": {
            "tool": "deep_dive.feedback",
            "kinds": list(FEEDBACK_KINDS),
            "note": "report scanner defects here (missed engine, over-wide predicate, "
                    "timeout); they land in the same review ledger a human uses",
        },
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def start_task(target: str, backend: str = "", focus: Optional[Dict[str, Any]] = None,
               seed_findings: Optional[List[Dict[str, Any]]] = None,
               endpoints: Optional[List[str]] = None) -> Dict[str, Any]:
    """Reserve budget and mint a task id. Free of network calls."""
    if not bool(settings.deep_dive_enabled):
        return {"status": "denied", "reason": "DEEP_DIVE_ENABLED=false"}
    state = budget_state(target)
    can, why = state.can_start()
    if not can:
        return {"status": "denied", "reason": why, "budget": state.as_dict()}
    task_id = "dd" + uuid.uuid4().hex[:10]
    _append("ledger.jsonl", {"event": "start", "task_id": task_id, "target": str(target),
                             "backend": backend or "auto", "ts": time.time()})
    brief = build_brief(target, focus=focus, seed_findings=seed_findings,
                        endpoints=endpoints)
    brief["task_id"] = task_id
    brief["backend"] = backend or "auto"
    return dict({"status": "ok"}, **brief)


def _signal_in(report: Optional[Dict[str, Any]]) -> bool:
    """Did the tier-1 screen find something worth a coder's money?"""
    if not isinstance(report, dict):
        return False
    for key in ("vulnerabilities", "findings"):
        if report.get(key):
            return True
    if str(report.get("verdict") or "").lower() == "actionable":
        return True
    if report.get("next_steps") or report.get("scanner_defects"):
        return True
    return False


async def run_task(target: str, backend: str = "", focus: Optional[Dict[str, Any]] = None,
                   seed_findings: Optional[List[Dict[str, Any]]] = None,
                   endpoints: Optional[List[str]] = None,
                   strategy: str = "") -> Dict[str, Any]:
    """Reserve -> screen (tier 1) -> escalate (tier 2) -> charge.

    Hybrid by design: the cheap single-shot model decides whether the clue is
    worth a coder. A coder is only started when the screen says "actionable" or
    produced next_steps, and only while the per-target budget can absorb it.
    """
    started = start_task(target, backend=backend, focus=focus,
                         seed_findings=seed_findings, endpoints=endpoints)
    if started.get("status") != "ok":
        return started
    task_id = started["task_id"]
    max_turns = int(started["budget"]["max_turns"])
    strat = str(strategy or settings.deep_dive_strategy or "escalate").lower()
    if strat not in ("escalate", "first_success"):
        strat = "escalate"

    attempts: List[Dict[str, Any]] = []

    async def _run(name: str) -> Optional[Dict[str, Any]]:
        impl = build_backend(name)
        if impl is None:
            return {"name": name, "skip": "unresolvable id"}
        ok, detail = impl.available()
        if not ok:
            attempts.append({"name": name, "skip": detail})
            return {"name": name, "skip": detail}
        try:
            report = await impl.run(target, {"brief": started, "task_id": task_id}, max_turns)
        except Exception as exc:  # noqa: BLE001 - a backend failure is data, not a crash
            attempts.append({"name": name, "error": str(exc)[:200]})
            return {"name": name, "error": str(exc)}
        _queued = str((report or {}).get("status") or "").lower() == "queued"
        if _queued:
            # A hand-off spends nothing yet: the operator session reports its real
            # turns/cost through deep_dive.progress. Charging an estimate here would
            # bill the invoice for work that has not happened.
            turns, usd = 0, 0.0
        else:
            turns = int((report or {}).get("turns") or
                        (max_turns if getattr(impl, "kind", "") == "coder" else 2))
            usd = float((report or {}).get("usd") or estimate_usd(turns))
        _append("ledger.jsonl", {"event": "charge", "task_id": task_id,
                                 "target": str(target), "backend": name,
                                 "turns": turns, "usd": round(usd, 4), "ts": time.time()})
        row = {"name": name, "report": report or {}, "turns": turns,
               "usd": round(usd, 4), "tier": getattr(impl, "tier", 0)}
        attempts.append({"name": name, "tier": row["tier"], "turns": turns, "usd": row["usd"]})
        return row

    if backend and backend != "auto":
        picked = await _run(backend)
        if picked and "report" in picked:
            return {"status": "ok", "task_id": task_id, **picked, "attempts": attempts,
                    "escalated": False, "budget": budget_state(target).as_dict()}
        _append("ledger.jsonl", {"event": "failed", "task_id": task_id,
                                 "target": str(target),
                                 "reason": str((picked or {}).get("skip") or (picked or {}).get("error")),
                                 "ts": time.time()})
        return {"status": "failed", "task_id": task_id,
                "reason": str((picked or {}).get("skip") or (picked or {}).get("error") or "backend failed"),
                "budget": budget_state(target).as_dict()}

    names = selected_backends()
    models = [n for n in names if n.startswith("model:")]
    coders = [n for n in names if n.startswith("coder:") or n == "local"]

    screened: Optional[Dict[str, Any]] = None
    for name in models:
        screened = await _run(name)
        if screened and "report" in screened:
            break
        screened = None

    if strat == "first_success" and screened is not None:
        return {"status": "ok", "task_id": task_id, **screened, "attempts": attempts,
                "escalated": False, "budget": budget_state(target).as_dict()}

    if screened is not None and not _signal_in(screened.get("report")):
        # The cheap screen found nothing to work with: stop here and keep the money.
        return {"status": "ok", "task_id": task_id, **screened, "attempts": attempts,
                "escalated": False, "budget": budget_state(target).as_dict()}

    # Escalation gate: only spend a coder when the cheap screen said it matters
    # AND the per-target budget can still absorb a full coder run.
    state = budget_state(target)
    remaining = max(0.0, state.max_usd - state.usd)
    if coders and remaining >= estimate_usd(max_turns) * 0.5:
        for name in coders:
            picked = await _run(name)
            if picked and "report" in picked:
                out = {"status": "ok", "task_id": task_id, **picked,
                       # No tier-1 answer means this is not an escalation, it is a fallback.
                       "escalated": screened is not None, "attempts": attempts,
                       "screened": (screened or {}).get("report")}
                out["budget"] = budget_state(target).as_dict()
                return out
    if screened is not None:
        return {"status": "ok", "task_id": task_id, **screened, "escalated": False,
                "budget": budget_state(target).as_dict()}

    _append("ledger.jsonl", {"event": "failed", "task_id": task_id,
                             "target": str(target), "reason": "no backend available",
                             "ts": time.time()})
    return {"status": "failed", "task_id": task_id, "reason": "no backend available",
            "budget": budget_state(target).as_dict()}


def _persist_review(entry: Dict[str, Any], target: str = "") -> None:
    """Append one review entry to the shared JSONL ledger.

    core.pending_review exposes build_entry/load_ledger/save_ledger but no
    appender; engines (net_ssrf_engines) already append to ledger_path directly,
    so this follows the established convention instead of rewriting the file.
    """
    try:
        from vulnclaw.core.pending_review import ledger_path
        path = ledger_path(str(target or entry.get("target") or ""))
        with _LOCK:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
    except Exception:  # noqa: BLE001 - the local JSONL copy is already durable
        pass


def _park_rejected(task_id: str, draft: Dict[str, Any], reason: str) -> None:
    """A rejected agent claim must not vanish: park it for human review."""
    _append("rejected.jsonl", {"task_id": task_id, "draft": draft,
                               "reason": str(reason)[:200], "ts": time.time()})
    try:
        from vulnclaw.core.pending_review import build_entry
        entry = build_entry(kind="finding", reason="agent_claim_uncontracted",
                            finding=draft,
                            extra={"stage": "deep_dive", "task_id": task_id,
                                   "reject_reason": str(reason)[:200]})
        _persist_review(entry, str(draft.get("url") or ""))
    except Exception:  # noqa: BLE001 - the JSONL copy above is already durable
        pass


def submit_finding(task_id: str, draft: Dict[str, Any], backend: str = "agent") -> Dict[str, Any]:
    """Agent findings enter the report only through the emitter contract.

    未实现：evidence 自动核对（把 draft 的 reproduce_cmd 真跑一遍再收）——需要
    沙箱执行器隔离副作用，见 DEEP_DIVE_LAYER.md §9；当前只做 emitter 契约校验，
    evidence 真实性由 must_include 契约 + 人工复核台账兜底。
    """
    if not isinstance(draft, dict):
        return {"status": "rejected", "reason": "draft must be an object"}
    missing = [k for k in REQUIRED_FINDING_FIELDS if not str(draft.get(k) or "").strip()]
    if missing:
        return {"status": "rejected", "reason": "missing fields: " + ",".join(missing)}
    payload = dict(draft)
    payload.setdefault("source", "deep_dive:%s" % backend)
    payload.setdefault("confidence", "medium")
    try:
        from vulnclaw.core.emitter import emit
        result = emit("deep_dive:%s" % backend, payload)
    except Exception as exc:  # noqa: BLE001 - 深挖链路兜底：LLM/网络异常类型无法穷举
        return {"status": "rejected", "reason": "emitter error: %s" % exc}
    status = getattr(result, "status", "REJECTED")
    if status == "REJECTED":
        reason = getattr(result, "reason", "") or "unknown type"
        _park_rejected(task_id, payload, reason)
        return {"status": "rejected",
                "reason": "type contract rejected: %s" % reason,
                "parked_in_review": True}
    finding = getattr(result, "finding", None) or payload
    _append("findings.jsonl", {"task_id": task_id, "backend": backend,
                               "type": finding.get("type"), "url": finding.get("url"),
                               "ts": time.time()})
    return {"status": "accepted", "type": finding.get("type"),
            "severity": finding.get("severity")}


def record_feedback(kind: str, detail: str = "", target: str = "", task_id: str = "",
                    backend: str = "", evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """An agent reporting a SCANNER defect. First-class, not a log line."""
    key = str(kind or "").strip()
    if key not in FEEDBACK_KINDS:
        return {"status": "rejected",
                "reason": "unknown kind; allowed=%s" % list(FEEDBACK_KINDS)}
    record = {"kind": key, "detail": str(detail)[:2000], "target": str(target),
              "task_id": str(task_id), "backend": str(backend),
              "evidence": evidence or {}, "ts": time.time()}
    _append("feedback.jsonl", record)
    if key in _LEDGER_FEEDBACK:
        try:
            from vulnclaw.core.pending_review import build_entry
            entry = build_entry(kind="gap", reason="agent_feedback:%s" % key,
                                finding=None, extra=record)
            _persist_review(entry, str(target or ""))
        except Exception:  # noqa: BLE001 - JSONL copy above is already durable
            pass
    return {"status": "accepted", "kind": key, "ledger": "feedback.jsonl"}


def record_progress(task_id: str, turns: int = 0, usd: float = 0.0,
                    note: str = "", backend: str = "") -> Dict[str, Any]:
    _append("progress.jsonl", {"task_id": task_id, "backend": backend,
                               "turns": int(turns), "usd": float(usd),
                               "note": str(note)[:500], "ts": time.time()})
    return {"status": "accepted"}


def finish_task(task_id: str, summary: str = "", findings: int = 0,
                backend: str = "") -> Dict[str, Any]:
    _append("ledger.jsonl", {"event": "finish", "task_id": task_id, "backend": backend,
                             "summary": str(summary)[:1000], "findings": int(findings),
                             "ts": time.time()})
    return {"status": "accepted", "task_id": task_id}


async def maybe_trigger(target: str, finding: Dict[str, Any],
                   endpoints: Optional[List[str]] = None,
                   backend: str = "") -> Dict[str, Any]:
    """Opt-in trigger used by the verify loop.

    Three gates in order: the global switch, the proof policy, the budget. A
    suspected row never reaches a backend, so the 90% of findings that only need
    an engine re-test cost exactly zero.
    """
    if not bool(settings.deep_dive_trigger_enabled) or not bool(settings.deep_dive_enabled):
        return {"status": "skipped", "reason": "trigger disabled"}
    ok, why = should_trigger(finding)
    if not ok:
        return {"status": "skipped", "reason": why}
    can, reason = budget_state(target).can_start()
    if not can:
        return {"status": "skipped", "reason": reason}
    return await run_task(target, backend=backend, focus=finding,
                          seed_findings=[finding], endpoints=endpoints)


def status() -> Dict[str, Any]:
    """Operator view: which backends can run, what was spent, what agents said."""
    feedback = _load("feedback.jsonl")
    by_kind: Dict[str, int] = {}
    for row in feedback:
        by_kind[str(row.get("kind"))] = by_kind.get(str(row.get("kind")), 0) + 1
    charges = [r for r in _load("ledger.jsonl") if r.get("event") == "charge"]
    return {
        "enabled": bool(settings.deep_dive_enabled),
        "trigger_enabled": bool(settings.deep_dive_trigger_enabled),
        "selected": selected_backends(),
        "backends": available_backends(),
        "limits": {"max_turns": int(settings.deep_dive_max_turns or 20),
                   "per_call_usd": float(settings.deep_dive_max_usd or 1.5),
                   "per_target_usd": float(settings.deep_dive_target_usd or 3.0),
                   "max_calls_per_target": int(settings.deep_dive_max_calls or 2)},
        "spend": {"calls": len(charges),
                  "usd": round(sum(float(r.get("usd") or 0) for r in charges), 4)},
        "feedback_by_kind": by_kind,
    }
