# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""策略决策台账（Policy Decision Ledger）——**持久化、只追加、可验篡改**的判定账本。

为什么需要它（本文件存在的唯一理由）：
    执行面的"管束"原先**散落在四处**（`core/http_client.py` 的 `url_in_scope` /
    `_scope_guard` / `check_egress` / `check_ssrf`、`core/danger_guard.py` 的
    `require_approval` / `require_tool_approval`、`dag/executor.py` 的
    `_reject_out_of_scope`、`distributed/__init__.py` 的信封级 scope 检查），
    而其中**唯一留下判定痕迹的地方**是 `DangerGuard._audit` —— 一个
    `_AUDIT_LIMIT = 200` 的**进程内 list**。进程一退，所有"放行 / 拒绝"的判定就
    全部消失：一个漏洞发现**无法被独立复现**，也无法回答"当时为什么放行/拦下"。
    本模块把那类判定落成**一行一条、哈希前后串接**的 JSONL 账本，删一行 / 改一行 /
    调换两行 / 删掉整代归档，`verify_ledger()` 都会给出 `(False, 原因)`。

与既有出证体系的关系（**别再造第二套规范化**）：
    `core/evidence_merkle.py` 与 `core/audit_receipt.py` 已经定义了本仓的哈希链
    写法与规范化口径（`json.dumps(..., ensure_ascii=False, sort_keys=True, default=str)`、
    sha256 十六进制、创世哈希 = 64 个 0、`(ok, reason)` 二元返回）。本模块**逐条对齐**
    这两者，不引入新算法、不引入新依赖（纯 stdlib）。

四条设计红线：
    1. **记录路径永不抛异常**：治理层的异常绝不允许影响执行流（见
       `core/tool_registry.py` 顶部红线注释）。`record_decision()` 吞掉一切异常并返回
       None；`verify_ledger()` 只在无法判定时返回 `(False, 原因)`，绝不抛。
    2. **跨代一条链**：超过 `_MAX_ROWS` 行即轮转成 **代文件**（`policy_ledger.1.jsonl`
       …），新段首行的 `prev` **续到上一代尾行**，因此删掉整代 = 断链，照样可验。
       单代覆盖（rollover 式）会丢掉链锚，本模块**有意不用**那种写法。
    3. **有界**：单文件受 `_MAX_ROWS` / `_MAX_BYTES` 双闸约束；代数量受
       `_MAX_GENERATIONS` 约束，超限时最老一代被裁掉，其尾哈希写进
       `policy_ledger.anchor.json` 作为新的链锚 —— 所以磁盘占用总量有上界，
       裁掉之后的历史**不再可验**（这是"有界"的必然代价，已在此显式声明）。
    4. **不新增配置项**：路径由 `paths.RUNTIME_DIR` 派生（与 `settings.PROJECT_CACHE_DIR`
       同一目录），不读任何新 setting —— 本仓有"声明了没人读 = 死配置"的机械守卫。

信任根声明（**别高估本机制**）：链锚（首行 prev / anchor 文件）本身没有密钥保护，
    `audit_receipt.build_receipt_chain(secret=...)` 那种 HMAC 语义**这里没有**。
    因此"持有写权限的人把整条链连锚一起重造"是**验不出**的；本机制保证的是
    **就地改动可检出**（改/删/换/删代），不是"来源可证"。二者别混为一谈。
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.paths import RUNTIME_DIR

#: 哈希算法与创世哈希 —— 与 `core/evidence_merkle.py` / `core/audit_receipt.py` 保持一致。
_ALGO = "sha256"
GENESIS = "0" * 64

LEDGER_VERSION = "1"

#: 判定类别（`kind` 字段的允许值）。前四类对应散落在四处的原管束点，
#: `compliance` 是合规模式硬上限的单独归口（被合规拦下 = 没做成的验证，必须留痕）。
#: 2026-10-16（外部评审缺口 ①②）新增两类执行面判定：
#:   · `budget` —— 单目标请求预算耗尽（执行点 `core/http_client.py::check_request_budget`，
#:     httpx/HTTP-2 出站收口；aiohttp 链路的既有执行点在 `core/utils.py:2221`）。
#:   · `kill`   —— 操作员全局急停（kill switch）。生产者：`core/http_client.py::check_kill_switch`
#:     （httpx/HTTP-2 出站收口的第一道闸，配置 `settings.kill_switch_file` 文件哨兵）。
KINDS: Tuple[str, ...] = ("scope", "egress", "ssrf", "danger", "compliance", "budget", "kill")

#: 单文件双闸（行数防一般增长，字节防单行超长撑爆）+ 代数量闸（总占用上界）。
_MAX_ROWS = 5000
_MAX_BYTES = 8 * 1024 * 1024
_MAX_GENERATIONS = 20

#: 单字段截断上限 —— 台账记的是"判定"，不是原文；超长 detail 只留前 N 字符。
_FIELD_MAX = 300
_SUBJECT_MAX = 200
_REASON_MAX = 300

#: 账本目录与文件名（由 RUNTIME_DIR 派生，**不硬编码绝对路径**）。
LEDGER_DIR = RUNTIME_DIR / "audit"
LEDGER_NAME = "policy_ledger.jsonl"

#: 进程内串行化：append 是"读尾 → 算哈希 → 写行"，并发写会算出同一条 prev。
_LOCK = threading.Lock()

#: 每段账本的进程内状态（seq / prev / 行数 / 字节数），键 = 规范化绝对路径。
_STATE: Dict[str, Dict[str, Any]] = {}


# --------------------------------------------------------------------- 路径


def ledger_path(path: Optional[Any] = None) -> Path:
    """当前段路径：显式传入优先，否则默认 `<RUNTIME_DIR>/audit/policy_ledger.jsonl`。"""
    if path is not None:
        return Path(path)
    return LEDGER_DIR / LEDGER_NAME


def anchor_path(path: Optional[Any] = None) -> Path:
    """链锚文件（仅在裁掉最老一代后才会出现）。"""
    p = ledger_path(path)
    return p.with_name(f"{p.stem}.anchor.json")


def _gen_path(target: Path, index: int) -> Path:
    return target.with_name(f"{target.stem}.{index}{target.suffix}")


def generations(path: Optional[Any] = None) -> List[Path]:
    """已轮转落地的前代文件，**从老到新**（`.1` → `.2` → …）。"""
    target = ledger_path(path)
    out: List[Path] = []
    index = 1
    while index <= 999:
        candidate = _gen_path(target, index)
        if not candidate.exists():
            break
        out.append(candidate)
        index += 1
    return out


def archive_path(path: Optional[Any] = None) -> Path:
    """最近一代归档：已有则返回最后一代，否则返回**即将创建**的第 1 代路径。"""
    gens = generations(path)
    if gens:
        return gens[-1]
    return _gen_path(ledger_path(path), 1)


def _key(path: Path) -> str:
    """进程内状态键 —— 只依赖字面路径，**不依赖文件是否存在**（否则轮转后键会漂移）。"""
    return os.path.abspath(str(path))


# ------------------------------------------------------------------ 规范/哈希


def _canon(obj: Any) -> str:
    """规范化序列化 —— 与 `core/evidence_merkle.py::_canon` 逐字对齐。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _clip(value: Any, limit: int) -> str:
    """截断为单行文本（台账是行协议：换行会撕裂 JSONL）。"""
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ")
    return text[:limit]


def _row_hash(row: Dict[str, Any]) -> str:
    """行哈希 = sha256(prev || sha256(canon(除 hash 外的全部字段)))。

    口径与 `audit_receipt.build_receipt_chain` 的 `sha256(f"{prev}|{record_hash}")`
    同源：**prev 参与哈希**，所以任何一行的改动都会向后传播，改一行必须重算其后全部行。
    """
    payload = {k: v for k, v in row.items() if k != "hash"}
    return _sha(f"{row.get('prev', GENESIS)}|{_sha(_canon(payload))}")


# --------------------------------------------------------------------- 读


def _read_rows(path: Path) -> List[Dict[str, Any]]:
    """读回一个文件全部行（坏行以 `{"__bad__": True}` 占位，交由 verify 报错）。"""
    rows: List[Dict[str, Any]] = []
    if not path.exists():
        return rows
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:  # noqa: BLE001 - 坏行留给 verify_ledger 判定
                rows.append({"__bad__": True, "__raw__": line[:120]})
                continue
            rows.append(obj if isinstance(obj, dict) else {"__bad__": True})
    return rows


def _read_anchor(path: Path) -> Optional[Dict[str, Any]]:
    rows = _read_rows(anchor_path(path))
    if not rows or rows[0].get("__bad__"):
        return None
    anchor = rows[0]
    if not anchor.get("tip_hash"):
        return None
    return anchor


def _write_anchor(path: Path, tip_hash: str, next_seq: int, pruned: int) -> None:
    """写链锚（裁代后才有；写失败只影响"有界"不影响判定，故吞异常）。"""
    try:
        payload = {
            "v": LEDGER_VERSION,
            "tip_hash": str(tip_hash),
            "next_seq": int(next_seq),
            "pruned_generations": int(pruned),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with open(anchor_path(path), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(_canon(payload) + "\n")
    except Exception:  # noqa: BLE001 - 链锚写失败不阻断记录
        pass


def _load_tail(path: Path) -> Dict[str, Any]:
    """算出该段尾部状态（seq / prev / 行数 / 字节数），用于接着往下写。

    当前段为空时依次回溯：最后一代归档尾行 → 链锚 → 创世哈希。
    """
    rows = _read_rows(path)
    if rows:
        last = rows[-1]
        try:
            seq = int(last.get("seq") or 0) + 1
        except Exception:  # noqa: BLE001 - 尾行 seq 被动过时从 0 起，verify 会另行报错
            seq = 0
        return {"seq": seq, "prev": str(last.get("hash") or GENESIS),
                "rows": len(rows), "size": _size_of(path)}
    gens = generations(path)
    if gens:
        gen_rows = _read_rows(gens[-1])
        if gen_rows:
            last = gen_rows[-1]
            try:
                seq = int(last.get("seq") or 0) + 1
            except Exception:  # noqa: BLE001
                seq = 0
            return {"seq": seq, "prev": str(last.get("hash") or GENESIS), "rows": 0, "size": 0}
    anchor = _read_anchor(path)
    if anchor:
        try:
            seq = int(anchor.get("next_seq") or 0)
        except Exception:  # noqa: BLE001
            seq = 0
        return {"seq": seq, "prev": str(anchor["tip_hash"]), "rows": 0, "size": 0}
    return {"seq": 0, "prev": GENESIS, "rows": 0, "size": 0}


def _size_of(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _state_for(path: Path) -> Dict[str, Any]:
    key = _key(path)
    state = _STATE.get(key)
    if state is None:
        state = _load_tail(path)
        _STATE[key] = state
    return state


# ------------------------------------------------------------------- 轮转


def _prune_generations(path: Path) -> None:
    """代数量超限时裁掉最老一代，并把它的尾哈希固化成新链锚。"""
    gens = generations(path)
    pruned = 0
    while len(gens) > _MAX_GENERATIONS:
        oldest = gens.pop(0)
        rows = _read_rows(oldest)
        tip = str(rows[-1].get("hash") or GENESIS) if rows else GENESIS
        try:
            next_seq = int(rows[-1].get("seq") or 0) + 1 if rows else 0
        except Exception:  # noqa: BLE001
            next_seq = 0
        try:
            os.remove(str(oldest))
        except OSError:
            break
        _write_anchor(path, tip, next_seq, pruned + 1)
        pruned += 1


def _rotate(path: Path) -> None:
    """把当前段整体挪成新的一代（**不覆盖旧代**，否则链锚会丢）。"""
    gens = generations(path)
    index = len(gens) + 1
    if path.exists():
        os.replace(str(path), str(_gen_path(path, index)))
    _STATE.pop(_key(path), None)
    _prune_generations(path)


# ------------------------------------------------------------------- 写入


def record_decision(
    kind: str,
    subject: Any,
    verdict: str,
    reason: Any = "",
    mode: Any = "",
    path: Optional[Any] = None,
) -> Optional[Dict[str, Any]]:
    """记一条策略判定（**追加一行**），返回写入的行；任何失败都吞掉并返回 None。

    Args:
        kind: 判定类别，取 `KINDS` 之一（未知值原样记录，不抛）。
        subject: 判定对象（工具名 / 节点 id / URL …），截断到 `_SUBJECT_MAX`。
        verdict: "allowed" / "denied"（其他值原样记录）。
        reason: 人可读的原因（截断到 `_REASON_MAX`）。
        mode: 生效模式（deny / prompt / allow / compliance …）。
        path: 覆盖账本路径（测试与多租户场景用），默认 `ledger_path()`。

    Returns:
        写入的完整行 dict（含 seq / ts / prev / hash），失败返回 None。
    """
    try:
        target = ledger_path(path)
        return _record_row(target, kind, subject, verdict, reason, mode)
    except Exception:  # noqa: BLE001 - 记录失败绝不影响判定（治理层红线）
        return None


def _record_row(
    target: Path,
    kind: Any,
    subject: Any,
    verdict: Any,
    reason: Any,
    mode: Any,
) -> Dict[str, Any]:
    """真正的追加实现（**只做 I/O，不再吞异常** —— 异常由 `record_decision` 兜住）。

    这么拆是为了让"是否会抛"这件事**可被测试**：`record_decision` 永不抛是契约，
    而 `_record_row` 抛出才是"没写进去"的诚实信号。
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        state = _state_for(target)
        # 双闸轮转：先看行数，再看字节（单行超长也能兜住）。
        if state["rows"] >= _MAX_ROWS or state["size"] >= _MAX_BYTES:
            _rotate(target)
            state = _load_tail(target)
            _STATE[_key(target)] = state
        row: Dict[str, Any] = {
            "v": LEDGER_VERSION,
            "seq": int(state["seq"]),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kind": _clip(kind, 32) or "unknown",
            "subject": _clip(subject, _SUBJECT_MAX),
            "verdict": _clip(verdict, 32) or "denied",
            "reason": _clip(reason, _REASON_MAX),
            "mode": _clip(mode, 32),
            "prev": str(state["prev"]) or GENESIS,
        }
        row["hash"] = _row_hash(row)
        line = _canon(row) + "\n"
        with open(target, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
        state["seq"] = int(row["seq"]) + 1
        state["prev"] = row["hash"]
        state["rows"] = int(state["rows"]) + 1
        state["size"] = int(state["size"]) + len(line.encode("utf-8"))
        return row


# ------------------------------------------------------------------- 校验


def _verify_segment(
    path: Path,
    label: str,
    expect_prev: str,
    expect_seq: int,
) -> Tuple[bool, str, str, int]:
    """校验单段：JSON 可解 → 哈希自洽 → prev 串链 → seq 连续 → 与锚点对齐。

    Returns:
        (ok, reason, tail_hash, next_seq)。`tail_hash` 供下一代续链比对。
    """
    rows = _read_rows(path)
    if not rows:
        return False, f"{label}为空（没有任何判定行）", expect_prev, expect_seq
    prev_hash = expect_prev
    expect_seq_value = expect_seq
    for index, row in enumerate(rows):
        where = f"{label}第 {index + 1} 行"
        if row.get("__bad__"):
            return False, f"{where} JSON 解析失败（行被改动或撕裂）", prev_hash, expect_seq_value
        stored = str(row.get("hash") or "")
        if stored != _row_hash(row):
            return False, f"{where}哈希不匹配（该行内容被改动）", prev_hash, expect_seq_value
        row_prev = str(row.get("prev") or "")
        if row_prev != prev_hash:
            extra = "" if index else "（首行 prev 对不上链锚：前代被删或首行被换）"
            return False, (f"{where} prev 断链（行被删除或重排："
                           f"期望 {prev_hash[:12]}…，实为 {row_prev[:12]}…）{extra}"), prev_hash, expect_seq_value
        try:
            actual_seq = int(row.get("seq") or 0)
        except Exception:  # noqa: BLE001 - seq 被改成非数字 = 被动过
            return False, f"{where} seq 非法（该行被改动）", prev_hash, expect_seq_value
        if actual_seq != expect_seq_value:
            return False, (f"{where} 序号不连续（期望 {expect_seq_value}，实为 {actual_seq}："
                           "有行被删除或插入）"), prev_hash, expect_seq_value
        prev_hash = stored
        expect_seq_value = actual_seq + 1
    return True, "一致", prev_hash, expect_seq_value


def verify_ledger(path: Optional[Any] = None) -> Tuple[bool, str]:
    """校验整条台账（含全部前代）的完整性，返回 `(ok, human_reason)`。

    与 `core/evidence_merkle.py::verify_evidence_chain` **同一返回契约**：
    永不抛异常，判不了就 `(False, 中文原因)`，一致则 `(True, "一致")`。

    覆盖的篡改形态：改一行（哈希不匹配）、删中间一行（prev 断链 + 序号跳号）、
    调换两行（同上）、改 verdict denied→allowed（哈希不匹配）、删一整代
    （跨代 prev 断链）、删掉全部前代（首行 prev 非创世且无锚）、
    行撕裂成非法 JSON（解析失败）。
    """
    try:
        target = ledger_path(path)
        gens = generations(target)
        if not gens and not target.exists():
            return False, f"未出账（台账不存在：{target}）"
        anchor = _read_anchor(target)
        if anchor:
            expect_prev = str(anchor["tip_hash"])
            try:
                expect_seq = int(anchor.get("next_seq") or 0)
            except Exception:  # noqa: BLE001
                expect_seq = 0
        else:
            expect_prev = GENESIS
            expect_seq = 0
        segments: List[Tuple[Path, str]] = [
            (gen, f"第 {i + 1} 代") for i, gen in enumerate(gens)
        ]
        if target.exists():
            segments.append((target, ""))
        for seg_path, label in segments:
            ok, reason, expect_prev, expect_seq = _verify_segment(
                seg_path, label, expect_prev, expect_seq
            )
            if not ok:
                return False, reason
        return True, "一致"
    except Exception as exc:  # noqa: BLE001 - 验不了也要给原因，不往上抛
        return False, f"台账校验失败（{type(exc).__name__}: {exc}）"


# --------------------------------------------------------------------- 读口


def read_decisions(limit: int = 50, path: Optional[Any] = None) -> List[Dict[str, Any]]:
    """读回最近 limit 条判定（跨前代，老→新）；失败返回空列表。"""
    try:
        target = ledger_path(path)
        rows: List[Dict[str, Any]] = []
        for gen in generations(target):
            rows.extend(_read_rows(gen))
        rows.extend(_read_rows(target))
        return [r for r in rows if not r.get("__bad__")][-int(limit):]
    except Exception:  # noqa: BLE001 - 读取失败不阻断调用方
        return []


def ledger_stats(path: Optional[Any] = None) -> Dict[str, Any]:
    """台账概况（真实路径 / 行数 / 字节数 / 前代数）—— 供探针与报告引用。"""
    try:
        target = ledger_path(path)
        gens = generations(target)
        return {
            "path": str(target),
            "exists": target.exists(),
            "rows": len(_read_rows(target)),
            "bytes": _size_of(target),
            "generations": len(gens),
            "archive": str(gens[-1]) if gens else str(_gen_path(target, 1)),
            "anchor": str(anchor_path(target)) if anchor_path(target).exists() else "",
            "rotated": bool(gens),
        }
    except Exception:  # noqa: BLE001 - 概况读取失败不阻断调用方
        return {"path": str(ledger_path(path)), "exists": False, "rows": 0, "bytes": 0,
                "generations": 0, "archive": "", "anchor": "", "rotated": False}


__all__ = [
    "GENESIS", "KINDS", "LEDGER_VERSION", "LEDGER_DIR", "LEDGER_NAME",
    "anchor_path", "archive_path", "generations", "ledger_path", "ledger_stats",
    "read_decisions", "record_decision", "verify_ledger",
]
