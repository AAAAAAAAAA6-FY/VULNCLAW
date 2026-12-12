# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""统一 CLI 入口。

子命令：vulnclaw scan / code / health / bandit-report / bandit-train / archive / flywheel
兼容：不带子命令时按旧 scan.py 参数风格转发（python scan.py --health 等）。
"""
from __future__ import annotations

import argparse
import os
import re
import sys

import vulnclaw.bootstrap  # noqa: F401 Environment solidification
from vulnclaw.paths import PROJECT_ROOT  # noqa: F401 Ensure path anchoring for loading


def _profile_help_text() -> str:
    """`--profile` 的 help 文案：**档位列表从 PROFILES 派生**，不手写。

    ⚠️ 2026-10-07（"声明≠实际"家族）：此前 `cli.py` 与 `scan_main.py` 各自手写档位列表，
    两处**都不完整**（都漏了 `budget`）
    ⇒ 用户照 `--help` 拼出的档位名会被 `get_profile()` fail-closed 抛 `ValueError`。
    派生后新增档位自动出现，不会再漂移。

    ⚠️ 别与 `SCAN_PROFILE`（strong/safe/aggressive）混淆—— 那是**另一条轴**，
    见 `settings._apply_profile`；`safe` **不是**本 flag 的合法值。
    """
    from vulnclaw.core.scan_profiles import PROFILES

    return (
        f"扫描预算模式（{'/'.join(PROFILES)}）：收窄引擎集合与 payload 深度、"
        "设定并发/超时/报告详细度；空=不启用（保持默认全量行为）。"
        "⚠️ 此处不接受 safe（SCAN_PROFILE 轴的档位，不是本flag 的合法值）。"
        "⚠️ 档位声明的墙钟会被 env 覆盖：PROFILE_SCAN_TIMEOUT_S>档位值即按 env 走，"
        "SCAN_COMPLETENESS_MODE=1 且 SCAN_DRAIN_HARD_CAP_S=0 时攻击阶段 drain 到空、"
        "不设丢弃式截止（2026-11-18 实测 fast 档 300s→2256s，启动时会打「档位墙钟」告警）。"
    )


def _run_scan_main(argv: list[str]) -> None:
    """以旧参数风格执行 scan_main（保留原 argparse 全量行为）。"""
    sys.argv = [str(PROJECT_ROOT / "scan.py")] + argv
    import vulnclaw.scan_main as _sm
    _sm.main()

def _write_client_config(client: str, config: dict) -> int:
    """把配置合并写入客户端配置文件（先备份 .bak，不覆盖已配置的其它 server）。"""
    import json
    import os
    import shutil
    from pathlib import Path

    if client == "cursor":
        path = Path.home() / ".cursor" / "mcp.json"
    elif client == "claude-desktop":
        if sys.platform == "win32":
            base = Path(os.environ.get("APPDATA") or Path.home())
            path = base / "Claude" / "claude_desktop_config.json"
        else:
            path = Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    else:
        print("# generic 客户端没有固定配置文件路径，请手动粘贴上面的片段。")
        return 0

    path.parent.mkdir(parents=True, exist_ok=True)
    merged: dict = {}
    if path.is_file():
        backup = path.with_name(path.name + ".bak")
        shutil.copyfile(path, backup)
        print(f"# 已备份原配置: {backup}")
        try:
            merged = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            print("# 原配置无法解析为 JSON，将写入全新配置（原文件已备份）")
            merged = {}

    servers = merged.get("mcpServers") or {}
    servers.update(config.get("mcpServers") or {})
    merged["mcpServers"] = servers
    path.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")

    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
            print("# 已收紧文件权限: 600（仅本人可读写）")
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            pass

    print(f"# 已写入: {path}")
    return 0


def _run_mcp(args) -> int:
    """MCP 子命令分发：serve / http / token / install"""
    import asyncio
    import json

    from vulnclaw.core.mcp_server import (
        MCP_CLIENT_PROFILES,
        build_mcp_client_config,
        generate_mcp_token,
        run_mcp_http,
    )

    action = getattr(args, "mcp_command", "")

    if action == "token":
        print(generate_mcp_token())
        return 0

    if action == "serve":
        from vulnclaw.core.mcp_server import main as _mcp_main

        _mcp_main()
        return 0

    if action == "http":
        token = getattr(args, "token", None)
        if not token and getattr(args, "token_file", None):
            try:
                from pathlib import Path

                token = Path(args.token_file).read_text(encoding="utf-8").strip()
            except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                print(f"读取 token 文件失败: {exc}")
                return 1

        if token and getattr(args, "token", None):
            print("# 安全提示：--token 直接传参会出现在系统进程列表里（同机其他用户 ps 可见）。")
            print("#   更安全的做法：vulnclaw mcp token > token.txt，然后用 --token-file ./token.txt")

        try:
            asyncio.run(
                run_mcp_http(
                    host=args.host,
                    port=args.port,
                    token=token,
                    allow_ips=getattr(args, "allow_ip", None),
                    trust_proxy=getattr(args, "trust_proxy", False),
                )
            )
        except ValueError as exc:
            print(f"拒绝启动: {exc}")
            return 1
        except KeyboardInterrupt:
            print("\nMCP HTTP Server 已停止")
        return 0

    if action == "banlist":
        from vulnclaw.core.mcp_server import BanList

        banlist = BanList()
        if getattr(args, "all", False):
            count = banlist.clear()
            print(f"已清空封禁表，共解除 {count} 个 IP")
            return 0
        if getattr(args, "unban", None):
            ok = banlist.unban(args.unban)
            print(f"{'已解封' if ok else '封禁表中没有这个 IP'}: {args.unban}")
            return 0
        print(json.dumps(banlist.snapshot(), ensure_ascii=False, indent=2))
        return 0

    if action == "install":
        try:
            config = build_mcp_client_config(
                client=args.client,
                mode=args.mode,
                cwd=str(PROJECT_ROOT),
                http_url=getattr(args, "http_url", None),
                token=getattr(args, "token", None),
            )
        except ValueError as exc:
            print(f"生成配置失败: {exc}")
            return 1

        printed = json.loads(json.dumps(config))
        printed_entry = printed.get("mcpServers", {}).get("vulnclaw", {})
        auth_value = (printed_entry.get("headers") or {}).get("Authorization", "")
        if auth_value.startswith("Bearer ") and getattr(args, "token", None):
            printed_entry["headers"]["Authorization"] = "Bearer ***（已隐藏，真实值来自你的 --token）"

        print(json.dumps(printed, ensure_ascii=False, indent=2))
        profile = MCP_CLIENT_PROFILES[args.client]
        print()
        print(f"# 客户端: {profile['label']}")
        print(f"# 配置文件: {profile['config_path']}")
        if getattr(args, "token", None):
            print("# ⚠️ 该配置含明文 token：别把配置文件提交进 Git，也别贴到聊天/工单里。")
        if getattr(args, "write", False):
            # Write with the original config (including real token), otherwise the client cannot connect
            return _write_client_config(args.client, config)
        print("# （仅打印）加 --write 可自动写入：会先备份为 .bak，再合并进已有配置。")
        return 0

    return 1


def _run_tools(args) -> int:
    """tools 子命令分发：status / verify / audit / evidence"""
    import json

    from vulnclaw.core.tool_governance import get_governance

    gov = get_governance()
    action = getattr(args, "tools_command", "status")
    if action == "evidence":
        #
        from pathlib import Path

        from vulnclaw.core.evidence_merkle import verify_evidence_chain

        _p = Path(str(getattr(args, "report", "") or ""))
        if not _p.is_file():
            print(json.dumps({"ok": False, "reason": f"报告文件不存在: {_p}"},
                             ensure_ascii=False, indent=2))
            return 2
        try:
            _loaded = json.loads(_p.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - Bad input must be clean, rc=2, no tolerance for raw traceback
            print(json.dumps({"ok": False, "reason": f"报告解析失败: {exc}"},
                             ensure_ascii=False, indent=2))
            return 2
        # Non-dict top-level (array/scalar) must not allow (report or {}).get(...) to raise AttributeError
        _rep = _loaded if isinstance(_loaded, dict) else {}
        _chain = _rep.get("evidence_chain")
        _chain = _chain if isinstance(_chain, dict) else {}
        try:
            _count = int(_chain.get("count") or 0)
        except (TypeError, ValueError):
            _count = 0
        _ok, _reason = verify_evidence_chain(_rep)
        print(json.dumps({
            "ok": _ok,
            "reason": _reason,
            "report": str(_p),
            "evidence_root": str(_rep.get("evidence_root") or ""),
            "algo": str(_chain.get("algo") or ""),
            "count": _count,
        }, ensure_ascii=False, indent=2))
        return 0 if _ok else 2
    if action == "verify":
        results = gov.verify_all()
        print(json.dumps(results, ensure_ascii=False, indent=2))
        bad = [r for r in results
               if r.get("status") not in ("ok", "absent", "unpinned", "unavailable")]
        return 2 if bad else 0
    if action == "audit":
        print(json.dumps(gov.audit_snapshot(), ensure_ascii=False, indent=2))
        return 0
    print(json.dumps(gov.status_snapshot(), ensure_ascii=False, indent=2))
    return 0



# ============================================================
# ============================================================


def _looks_like_scan(argv: list) -> bool:
    """旧风格 argv 是否是一次**扫描**调用（用于决定要不要过授权闸门）。

    只在"看起来会真发请求"时过闸：含 `-t/--target` 或 `-l/--target-list`，
    且不含只读/离线动作（`--health` / `--code` / `--install` /
    `--list-plugins` / `--update-plugins`）。
    判错方向**安全**：判成"不是扫描" ⇒ 不过闸（等价旧行为）；判成"是扫描" ⇒
    过闸，而闸门在 AUTHZ_REQUIRE 为假时立即放行，故不会误伤。
    """
    args = [str(a) for a in (argv or [])]
    if not any(a in ("-t", "--target", "-l", "--target-list") for a in args):
        return False
    return not any(a in ("--health", "--code", "--install", "--list-plugins",
                         "--update-plugins", "--help", "-h") for a in args)


def _extract_target(argv: list) -> str:
    """从旧风格 argv 里取第一个 `-t/--target` 的值（取不到返回空串）。"""
    args = [str(a) for a in (argv or [])]
    for i, a in enumerate(args):
        if a in ("-t", "--target") and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--target="):
            return a.split("=", 1)[1]
    return ""



# RFC6265 token=value pairs; a natural-language instruction always contains bare
# spaces, which this pattern forbids -- that is the whole discriminator.
_COOKIE_PAIR = r"[!#$%&'*+\-.^_\`|~0-9A-Za-z]+=[^;\s]*"
_COOKIE_RE = re.compile(r"^\s*%s(\s*;\s*%s)*\s*$" % (_COOKIE_PAIR, _COOKIE_PAIR))


def _classify_auth(raw: str, forced: str = "auto"):
    """'file' | 'cookie' | 'instruction' for the one-stop --auth flag."""
    s = (raw or "").strip()
    kind = (forced or "auto").lower()
    if kind == "auto":
        if s.startswith("@") and len(s) > 1:
            kind = "file"
        elif _COOKIE_RE.match(s):
            kind = "cookie"
        else:
            kind = "instruction"
    return kind, (s[1:] if kind == "file" else s)


def _authz_scan_gate(target: str) -> None:
    """**扫描开始前**的授权闸门（fail-closed）。`settings.authz_require` 为假 ⇒ 立即返回。

    真值判定沿用全仓既有口径：`authz_require` 是 pydantic bool（env `AUTHZ_REQUIRE`
    经 pydantic 解析，`1/true/yes/on` 均为真），故这里直接按布尔用，不再自造真值解析。

    通过时：把授权书的 targets 作为**该次扫描的范围来源**并打一条 INFO；
    `settings.allowed_scope` 为空时同步写入（授权书即范围声明），
    非空时**不覆盖**用户的显式配置，只报告并检查目标是否落在授权范围内。
    失败时：明确报错并 `sys.exit(2)`（拒绝执行），绝不静默放行。
    """
    try:
        from vulnclaw.config.settings import settings as _st
    except Exception as exc:  # noqa: BLE001 - Unreadable configuration ⇒ fail-closed (do not assume 'no authorization');
        print("❌ [授权闸门] 无法读取配置（AUTHZ_REQUIRE 状态未知）⇒ 拒绝执行: %s" % exc,
              file=sys.stderr)
        sys.exit(2)
    if not bool(_st.authz_require):
        return
    from vulnclaw.core import authz_doc as _ad

    doc_file = str(_st.authz_doc_file or "").strip()
    if not doc_file:
        print("❌ [授权闸门] AUTHZ_REQUIRE 已开启但未配置 AUTHZ_DOC_FILE"
              "（无授权书 ⇒ 拒绝执行；fail-closed）", file=sys.stderr)
        sys.exit(2)
    ok, reason, doc = _ad.load_and_verify(doc_file)
    if not ok:
        print("❌ [授权闸门] 授权书校验失败 ⇒ 拒绝执行扫描：%s\n    文件: %s"
              % (reason, doc_file), file=sys.stderr)
        sys.exit(2)
    entries = _ad.authorization_targets(doc)
    if not entries:
        print("❌ [授权闸门] 授权书 targets 为空 ⇒ 不构成任何授权（拒绝执行；fail-closed）",
              file=sys.stderr)
        sys.exit(2)
    tgt = str(target or "").strip()
    if tgt and not _ad.target_in_authorization(tgt, entries=entries):
        print("❌ [授权闸门] 目标不在授权书白名单内 ⇒ 拒绝执行\n"
              "    目标    : %s\n    授权范围: %s" % (tgt, ", ".join(entries)),
              file=sys.stderr)
        sys.exit(2)
    cur_scope = str(_st.allowed_scope or "").strip()
    if not cur_scope:
        _st.allowed_scope = ",".join(entries)
        print("ℹ️  [授权闸门] 本次扫描范围来自授权书（ALLOWED_SCOPE 未配置，已按授权书 targets 生效）: "
              "%s" % ", ".join(entries))
    else:
        print("ℹ️  [授权闸门] 本次扫描范围来自授权书校验（ALLOWED_SCOPE 已显式配置，不覆盖）: "
              "目标 %s 命中授权范围 %s" % (tgt or "-", ", ".join(entries)))


def _run_authz(args) -> int:
    """authz 子命令分发：verify / sign。

    契约：stdout 只承载 JSON（供管道消费），人读信息走 stderr；
    `(ok, reason)` 二元语义与既有 verify 子命令一致（rc=0 通过 / rc=2 失败）。
    """
    import json

    from vulnclaw.core import authz_doc as _ad

    action = getattr(args, "authz_command", "")
    if action == "verify":
        path = str(getattr(args, "file", "") or "").strip()
        if not path:
            from vulnclaw.config.settings import settings as _st

            path = str(_st.authz_doc_file or "").strip()
        if path:
            ok, reason, doc = _ad.load_and_verify(path)
        else:
            ok, reason, doc = False, "未提供授权书路径（--file 或 AUTHZ_DOC_FILE）", None
        payload = {"ok": bool(ok), "reason": reason, "file": path}
        if doc is not None:
            payload.update(_ad.summary(doc))
            payload["targets_normalized"] = _ad.authorization_targets(doc)
            vok, vreason = _ad.check_validity(doc)
            payload["validity_ok"] = bool(vok)
            payload["validity_reason"] = vreason
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if ok else 2
    if action == "sign":
        key = _ad.key_from_env()
        if not key:
            print("❌ 未配置 HMAC 密钥（环境变量 %s）⇒ 无法签发（fail-closed）" % _ad.KEY_ENV,
                  file=sys.stderr)
            return 2
        targets = str(getattr(args, "targets", "") or "").strip()
        if not targets:
            print("❌ 缺少 --targets（逗号分隔的域名 / CIDR 列表）", file=sys.stderr)
            return 2
        doc = _ad.build_document(
            issuer=str(getattr(args, "issuer", "") or ""),
            subject=str(getattr(args, "subject", "") or ""),
            targets=targets,
            days=int(getattr(args, "days", 30) or 30),
            not_before=str(getattr(args, "not_before", "") or ""),
        )
        signed = _ad.sign_document(doc, key)
        out_path = str(getattr(args, "out", "") or "").strip()
        text = json.dumps(signed, ensure_ascii=False, indent=2, sort_keys=True)
        if out_path:
            from pathlib import Path

            Path(out_path).write_text(text + "\n", encoding="utf-8", newline="\n")
            print("ℹ️  已签发授权书: %s" % out_path, file=sys.stderr)
        print(text)
        return 0
    print("用法: vulnclaw authz verify --file <path> | vulnclaw authz sign --targets <list>",
          file=sys.stderr)
    return 2


def _run_interop(args) -> int:
    """interop 子命令分发：formats / import / export。

    全部离线确定性；stdout 只承载数据（供管道消费），人读摘要走 stderr。
    输入文件不存在 / 非 UTF-8 编码 / 读取失败 / 未知格式 → 一律 rc=2 + 单行中文
    stderr（`sys.exit(2)` 或 `return 2`），**绝不容忍裸 traceback**。
    """
    from vulnclaw.core import interop as _iop

    action = getattr(args, "interop_command", "formats")

    def _read(path: str) -> str:
        if path == "-":
            return sys.stdin.read()
        if not os.path.isfile(path):
            print("输入文件不存在: {}".format(path), file=sys.stderr)
            sys.exit(2)
        # 2026-10-04: Decode/Read exceptions must be handled here. The original implementation of `open+read` was bare
        # rc=1 + raw traceback, inconsistent with clean rc=2 for "file not found" (practically reproducible).
        # Three types of input errors are unified to rc=2 + single-line Chinese stderr; see the contract
        # tests/test_output_persist_guards.py::test_interop_non_utf8_contract。
        try:
            with open(path, "r", encoding="utf-8") as _fh:
                return _fh.read()
        except UnicodeDecodeError:
            print("输入文件不是 UTF-8 编码: {}".format(path), file=sys.stderr)
            sys.exit(2)
        except OSError as exc:
            print("输入文件读取失败: {}".format(exc), file=sys.stderr)
            sys.exit(2)

    if action == "formats":
        matrix = _iop.supported_formats()
        for fmt in sorted(matrix):
            flags = [fl for fl in ("import", "export") if matrix[fmt].get(fl)]
            print("{:<16}{}".format(fmt, ", ".join(flags)))
        return 0

    if action == "import":
        text = _read(args.file)
        try:
            res = _iop.import_any(text, args.fmt)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print("imported {}, skipped {}".format(len(res), res.skipped), file=sys.stderr)
        if len(res) > 0:
            if getattr(args, "export_fmt", ""):
                sys.stdout.write(_iop.export_any(_iop.to_unified_dicts(res), args.export_fmt))
            else:
                sys.stdout.write(_iop.export_jsonl(res))
        return 0

    if action == "export":
        text = _read(args.file)
        try:
            res = _iop.import_any(text, "jsonl")
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print("exported {}, skipped {}".format(len(res), res.skipped), file=sys.stderr)
        if len(res) > 0:
            sys.stdout.write(_iop.export_any(_iop.to_unified_dicts(res), args.fmt))
        return 0
    return 2




def _run_disclosure(args) -> int:
    """disclosure 子命令分发：models / retention / sovereignty / feed-qa。

    这四个动作对应的规范文档在 docs/ 下（MODEL_DISCLOSURE.md / DATA_RETENTION.md /
    DATA_SOVEREIGNTY.md），但文档里的表格不是手抄的：本命令打印的 JSON 就是同一份
    代码实时读 settings 与运行时目录得到的结构 —— 改配置后重跑即可自证文档是否过期。

    契约沿用 interop：stdout 只承载 JSON（供管道 / 评审归档消费），人读摘要走 stderr；
    参数错误 rc=2 + 单行中文 stderr，**绝不容忍裸 traceback**。
    """
    import json

    action = getattr(args, "disclosure_command", "")

    def _emit(obj) -> None:
        print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))

    def _read_json(path: str):
        if not os.path.isfile(path):
            print("输入文件不存在: {}".format(path), file=sys.stderr)
            return None
        try:
            with open(path, "r", encoding="utf-8") as _fh:
                return json.load(_fh)
        except (OSError, ValueError) as exc:
            print("输入文件不是合法 JSON: {}".format(exc), file=sys.stderr)
            return None

    def _write_json(path: str, obj) -> None:
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as _fh:
                _fh.write(json.dumps(obj, ensure_ascii=False, indent=2, default=str))
            os.replace(tmp, path)
        except OSError as exc:
            print("凭证写入失败: {}".format(exc), file=sys.stderr)
            return False
        return True

    if action == "models":
        from vulnclaw.core.model_disclosure import (
            build_attestation_receipt,
            foundation_model_disclosure,
            re_attestation,
        )

        current = foundation_model_disclosure()
        if not args.attest:
            _emit(current)
            return 0
        previous = _read_json(args.attest)
        if previous is None:
            return 2
        att = re_attestation(previous, current)
        _emit(att)
        if args.receipt:
            receipt = build_attestation_receipt(
                previous, current, att, secret=args.secret or "")
            if not _write_json(args.receipt, receipt):
                return 2
            print("已写出再证明凭证: {}".format(args.receipt), file=sys.stderr)
        if att["material"] and args.fail_on_material:
            print("基座模型发生实质变更，需人工重新评审", file=sys.stderr)
            return 1
        return 0

    if action == "retention":
        from vulnclaw.core.data_retention import (
            compact_with_receipt,
            retention_policy,
            runtime_inventory,
        )

        if args.compact:
            result = compact_with_receipt(
                receipt_path=args.receipt,
                dry_run=args.dry_run,
                secret=args.secret or "",
            )
            _emit(result)
            print("待清理文件 {} 个（dry_run={}）".format(
                result["doomed_file_count"], result["dry_run"]), file=sys.stderr)
            return 0
        policy = retention_policy()
        if args.inventory:
            # stdout carries only one machine-readable payload (pipeline consumption agreement), so the inventory result
            policy["inventory"] = runtime_inventory()
        _emit(policy)
        return 0

    if action == "sovereignty":
        from vulnclaw.core.data_sovereignty import residency_posture

        _emit(residency_posture())
        return 0

    if action == "feed-qa":
        from vulnclaw.core.data.cve_index_builder import feed_qa_report

        report = feed_qa_report(index_dir=args.index_dir or None)
        _emit(report)
        if report["ok"]:
            print("情报索引质量通过".format(), file=sys.stderr)
            return 0
        print("情报索引质量不通过: {}".format("; ".join(report["reasons"])),
              file=sys.stderr)
        return 1 if args.strict else 0

    return 2


def _run_ledger(args) -> int:
    """ledger 子命令分发：verify / show / stats。

    2026-10-20：把 `core/policy_ledger.py` 的**验**面接到 CLI —— 此前 4 个生产写口
    （danger_guard / http_client ×3 / mcp_server）只往台账里写，而 verify_ledger /
    read_decisions / ledger_stats 仅被测试调用，即「写了但没人能独立验」，hash 链的
    审计价值≈0。本命令就是那个独立验收入口（与 tools evidence 同一思路）。

    退出码（fail-closed 门禁语义，CI/脚本可据此分支）：
      0 = 通过（含「从未出账」的真空一致，见下）
      1 = 台账存在且校验失败（被改 / 断链 / 非法 JSON / 验不了）—— 唯一的真失败
      2 = 参数错误或动作未知

    「台账不存在」（当前段与全部前代都没有 ⇒ 本机从未做出过任何被记录的判定）判定为
    **rc=0**，理由：它不是「被篡改」，而是「无内容可篡改」；若因此 rc=1，任何把
    `scan && ledger verify` 串起来的普通脚本都会在全新部署上平白失败。stderr 仍显式
    打印「未出账」提示，JSON 里的 exists/never_written 才是事实来源；需要「必须存在」
    的严格门禁加 `--require-existing`，此时缺失即 rc=1。
    """
    import json

    action = getattr(args, "ledger_command", "") or "verify"
    path = getattr(args, "path", "") or None

    def _emit(obj) -> None:
        print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))

    if action == "verify":
        from vulnclaw.core.policy_ledger import ledger_stats, verify_ledger

        ok, reason = verify_ledger(path)
        st = ledger_stats(path)
        never_written = (not st.get("exists")) and not st.get("generations")
        payload = {
            "ok": bool(ok),
            "reason": str(reason),
            "path": str(st.get("path") or ""),
            "exists": bool(st.get("exists")),
            "rows": st.get("rows"),
            "bytes": st.get("bytes"),
            "generations": st.get("generations"),
            "anchor": str(st.get("anchor") or ""),
            "rotated": bool(st.get("rotated")),
            "never_written": bool(never_written),
        }
        _emit(payload)
        if ok:
            print("策略台账校验通过：{}（{} 条判定 / {} 代）".format(
                payload["path"], payload["rows"], payload["generations"]), file=sys.stderr)
            return 0
        if never_written and not getattr(args, "require_existing", False):
            print("台账尚未出账（从未记录过判定）：{}；按真空一致通过，"
                  "需要「必须存在」的门禁请加 --require-existing".format(payload["path"]),
                  file=sys.stderr)
            return 0
        print("策略台账校验失败: {}".format(reason), file=sys.stderr)
        return 1

    if action == "show":
        from vulnclaw.core.policy_ledger import read_decisions

        raw_limit = getattr(args, "limit", 50)
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            print("--limit 必须是整数: {}".format(raw_limit), file=sys.stderr)
            return 2
        if limit <= 0:
            print("--limit 必须为正整数: {}".format(limit), file=sys.stderr)
            return 2
        rows = read_decisions(limit=limit, path=path)
        _emit({"path": str(path or ""), "limit": limit,
               "count": len(rows), "decisions": rows})
        return 0

    if action == "stats":
        from vulnclaw.core.policy_ledger import ledger_stats

        _emit(ledger_stats(path))
        return 0

    print("未知的 ledger 动作: {}".format(action), file=sys.stderr)
    return 2


def _run_rank(args) -> int:
    """rank 子命令分发：shadow / evaluate。

    2026-11-03：把 `core/llm_finding_ranker.py` 接到 CLI —— 此前该模块「有实现、
    有 29 个测试」，但 `rank_findings_shadow` / `evaluate_ranking` 在全仓**零个
    生产调用点**，也没有任何 CLI 参数能触发它，即「声明了但永远不会跑到」。
    这正是 `docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md` §8「已知失败史」里
    记过的同一病理（`ai_probe_enabled`、`default_rule_dir` 两次前科）。本命令就是
    那个能真跑到的入口。

    **边界（不可越过）**：`core/model_disclosure.py` 的 never_delegated 明示
    「结论落库与报告排序永不委托模型」。因此本命令只做 **shadow**：输出一份
    「建议阅读顺序 + 解释」，`production_order_changed` 恒为 `false`，
    `report_generator.normalize_vulns` 的确定性排序**一行不改**。

    退出码：
      0 = 拿到了结果（**含降级**——模型不可用是设计的确定性行为，降级原因在 JSON 里）
      1 = 加 `--require-applied` 且实际降级（CI 想「必须真排出来」时用）
      2 = 参数错误 / 输入文件不合法
    """
    import json

    action = getattr(args, "rank_command", "") or "shadow"

    def _emit(obj) -> None:
        print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))

    def _read_json(path: str):
        if not path:
            print("缺少 --input（或该动作要求的路径参数）", file=sys.stderr)
            return None
        if not os.path.isfile(path):
            print("输入文件不存在: {}".format(path), file=sys.stderr)
            return None
        try:
            with open(path, "r", encoding="utf-8") as _fh:
                return json.load(_fh)
        except (OSError, ValueError) as exc:
            print("输入文件不是合法 JSON: {}".format(exc), file=sys.stderr)
            return None

    def _findings_of(payload):
        """从报告 JSON 取 findings；也接受裸 list（便于手工造小样本）。"""
        if isinstance(payload, list):
            return [x for x in payload if isinstance(x, dict)]
        if isinstance(payload, dict):
            for key in ("vulnerabilities", "findings", "results"):
                value = payload.get(key)
                if isinstance(value, list):
                    return [x for x in value if isinstance(x, dict)]
        return None

    if action == "shadow":
        from vulnclaw.core.llm_finding_ranker import MAX_ITEMS, rank_findings_shadow

        payload = _read_json(getattr(args, "input", ""))
        if payload is None:
            return 2
        findings = _findings_of(payload)
        if findings is None:
            print("输入里找不到 findings 数组（vulnerabilities / findings / results）",
                  file=sys.stderr)
            return 2
        if not findings:
            print("输入里 findings 为空，无可排序内容", file=sys.stderr)
            return 2

        raw_max = getattr(args, "max_items", MAX_ITEMS)
        try:
            max_items = int(raw_max)
        except (TypeError, ValueError):
            print("--max-items 必须是整数: {}".format(raw_max), file=sys.stderr)
            return 2
        if max_items <= 0:
            print("--max-items 必须为正整数: {}".format(raw_max), file=sys.stderr)
            return 2

        import asyncio

        result = asyncio.run(rank_findings_shadow(
            findings,
            model=str(getattr(args, "model", "") or ""),
            max_items=max_items,
        ))

        # sequence information is only in this output; the caller uses it for manual comparison
        order = []
        for item in result.ranked:
            from vulnclaw.core.llm_finding_ranker import finding_id_of

            fid = finding_id_of(item)
            order.append({
                "finding_id": fid,
                "type": item.get("type", ""),
                "severity": item.get("severity", ""),
                "url": str(item.get("url", ""))[:200],
                "reason": result.explanations.get(fid, ""),
            })

        out = {
            "mode": result.mode,
            "applied": bool(result.applied),
            "retention": result.retention,
            "degraded_reason": result.degraded_reason,
            "cache_key": result.cache_key,
            "input_count": len(findings),
            "ranked_count": len(result.ranked),
            "production_order_changed": False,
            "order": order,
        }
        _emit(out)

        out_path = getattr(args, "out", "") or ""
        if out_path:
            tmp = out_path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as _fh:
                    _fh.write(json.dumps(out, ensure_ascii=False, indent=2, default=str))
                os.replace(tmp, out_path)
                print("影子排序已写入: {}".format(out_path), file=sys.stderr)
            except OSError as exc:
                print("结果写入失败: {}".format(exc), file=sys.stderr)
                return 2

        if result.applied:
            print("影子排序建议已生成：{} 条（生产排序未改变）".format(len(result.ranked)),
                  file=sys.stderr)
            return 0
        print("影子排序降级（这是设计的确定性行为，不是崩溃）：{}".format(
            result.degraded_reason), file=sys.stderr)
        return 1 if getattr(args, "require_applied", False) else 0

    if action == "evaluate":
        from vulnclaw.core.llm_finding_ranker import evaluate_ranking

        ranked_payload = _read_json(getattr(args, "ranked", ""))
        if ranked_payload is None:
            return 2
        if isinstance(ranked_payload, dict):
            ranked_ids = ranked_payload.get("order") or ranked_payload.get("ranked") or []
        else:
            ranked_ids = ranked_payload
        if not isinstance(ranked_ids, list):
            print("--ranked 必须是 id 列表或含 order/ranked 的 JSON 对象", file=sys.stderr)
            return 2
        ranked_ids = [
            str(x.get("finding_id", "")) if isinstance(x, dict) else str(x)
            for x in ranked_ids
        ]
        ranked_ids = [x for x in ranked_ids if x]
        if not ranked_ids:
            print("--ranked 里没有可用的 finding_id", file=sys.stderr)
            return 2

        rel_payload = _read_json(getattr(args, "relevance", ""))
        if not isinstance(rel_payload, dict):
            print("--relevance 必须是 {finding_id: 分数} 的 JSON 对象", file=sys.stderr)
            return 2

        raw_k = getattr(args, "k", 10)
        try:
            k = int(raw_k)
        except (TypeError, ValueError):
            print("--k 必须是整数: {}".format(raw_k), file=sys.stderr)
            return 2

        _emit(evaluate_ranking(ranked_ids, rel_payload, k=k))
        return 0

    print("未知的 rank 动作: {}".format(action), file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)

    if not argv or argv[0] in ("-h", "--help"):
        argv = ["--help"]
    elif argv[0] == "resume":
        _run_scan_main(["--resume", *argv[1:]])
        return
    elif argv[0] not in ("scan", "code", "health", "mcp", "setup", "verify", "tools", "bandit-report", "bandit-train", "archive", "flywheel", "baseline", "interop", "autofix", "authz", "disclosure", "ledger", "rank"):
        # Compatibility mode: non-subcommand -> directly forward old scan.py style (retains all old parameter behaviors)
        # Cannot only take effect on subcommand path (otherwise one python scan.py -t X bypasses it).
        # The compat entry bypasses the parser, so `--mode` must be translated here
        # or `python scan.py -t X --mode dag` silently means "default" (review F10).
        if "--mode" in argv:
            _i = argv.index("--mode")
            _val = argv[_i + 1] if _i + 1 < len(argv) else ""
            del argv[_i:_i + 2]
            if _val == "dag" and "--dag" not in argv:
                argv.append("--dag")
            elif _val not in ("dag", "default", ""):
                print(f"❌ --mode 只接受 default/dag，收到 {_val!r}", file=sys.stderr)
                sys.exit(2)
        if _looks_like_scan(argv):
            _authz_scan_gate(_extract_target(argv))
        _run_scan_main(argv)
        return

    parser = argparse.ArgumentParser(
        prog="vulnclaw",
        description="VULNCLAW - AI 驱动的渗透测试平台\n\n支持扫描、代码审计、健康检查、安装四大子命令。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="使用示例:\n  python scan.py setup --download-thirdparty   # 首次使用先跑这个（下载 nuclei/ffuf/...）\n  python scan.py scan -t https://example.com\n  python scan.py code --repo ./myproject\n  python scan.py health",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="启动扫描任务",
        description="启动 VULNCLAW 扫描任务，支持多种扫描模式和高级选项。",
        epilog="示例:\n  vulnclaw scan -t https://example.com\n  vulnclaw scan -t https://example.com --deep --dangerous\n  vulnclaw scan -t https://example.com --dag --agents 5",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan_parser.add_argument("-t", "--target", required=True, help="目标 URL（必填）")
    scan_parser.add_argument(
        "--artifact",
        action="append",
        default=[],
        metavar="PATH",
        help="本地样本文件路径（PE/ELF/APK/DEX），可重复；交给离线静态逆向引擎分析",
    )
    scan_parser.add_argument(
        "--initial-qps",
        type=int,
        default=3,
        help="初始 QPS（每秒请求数），默认 3。扫描器会根据响应动态调整。",
    )
    scan_parser.add_argument(
        "--max-tasks",
        type=int,
        default=200,
        help="最大并发任务数，默认 200。增大可提升速度但增加目标负载。",
    )
    scan_parser.add_argument(
        "--profile",
        default="",
        help=_profile_help_text(),
    )
    scan_parser.add_argument(
        "--adaptive",
        dest="adaptive",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="启用自适应并发（**默认已开启**；--no-adaptive 关闭）。",
    )
    scan_parser.add_argument(
        "--dag",
        dest="dag",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    scan_parser.add_argument(
        "--mode",
        choices=["default", "dag"],
        default="default",
        help="运行模式：default=常规编排；dag=侦察→攻击→验证→利用→报告（等价于旧 --dag）。",
    )
    scan_parser.add_argument(
        "--agents",
        type=int,
        default=3,
        help="DAG 模式下的并行 Agent 数量，默认 3。建议 3~10。",
    )
    scan_parser.add_argument(
        "--deep", "--deep-recon",
        dest="deep",
        action="store_true",
        help="启用**深度侦察**（子域名/存活/JS/端口/目录全量收集，耗时但覆盖更全）。"
             "注意：这是侦察深度，不是深挖层（深挖层由 DEEP_DIVE_* 环境变量控制）。",
    )
    scan_parser.add_argument(
        "--agent-coordinator",
        action="store_true",
        help="启用多智能体协调器：recon/analysis/exploit/verify 并发深扫 + 共享黑板知识融合（Tier-1 确定性引擎）。",
    )
    scan_parser.add_argument(
        "--dangerous",
        action="store_true",
        help="危险模式：实际执行漏洞利用（默认仅生成 POC 报告，不实际攻击）。",
    )
    scan_parser.add_argument(
        "--resume-scan",
        dest="resume_scan",
        action="store_true",
        help="P5-1: 从 SQLite 断点恢复扫描（kill -9 后续跑，跳过已完成阶段）。",
    )
    scan_parser.add_argument(
        "--diff",
        action="store_true",
        help="E3.2: 增量扫描——只测相对上次目标画像的变化面（复用 A3.2 画像，无基线自动全量建立）。",
    )
    scan_parser.add_argument(
        "--handoff",
        dest="handoff",
        action="store_true",
        # Still accepted for old scripts, but never silently ignored: the scan
        # branch prints a warning to stderr (review F4). Downstream has no such flag.
        help=argparse.SUPPRESS,
    )
    scan_parser.add_argument(
        "--handoff-feedback",
        dest="handoff_feedback",
        default="",
        help="R146: 外部裁决回灌文件路径（handoff_*.json 被外部 AI/人工批注 decisions 后的副本）。"
             "命中 url+type+parameter 的 finding 用外部结论作决定票，免 AI 投票。空=不回灌。",
    )
    scan_parser.add_argument(
        "--replay",
        default="",
        help="重放外部 AI 给出的验证步骤（JSON 文件路径）。安全约束：只接受白名单步骤类型"
             "（login/http_request/wait/expect）与 HTTP 描述（curl 只解析不执行），"
             "且请求目标必须落在本扫描目标域内。只对你自己信任的来源使用。",
    )
    scan_parser.add_argument(
        "--proxy",
        help="HTTP/HTTPS 代理地址，例如 http://127.0.0.1:8080 （用于通过抓包代理等工具转发流量）。",
    )
    scan_parser.add_argument(
        "--no-proxy",
        dest="no_proxy",
        action="store_true",
        help="本次直连：忽略 .env 里配置的 PROXY。",
    )
    scan_parser.add_argument(
        "--no-passive",
        dest="no_passive",
        action="store_true",
        help="禁用浏览器被动爬虫（不自动启动 Playwright 采集流量）。",
    )
    scan_parser.add_argument(
        "--metrics-port",
        type=int,
        default=0,
        help="启动 Prometheus 指标服务器端口，0=禁用（默认）。用于监控扫描性能。",
    )
    scan_parser.add_argument(
        "--http2",
        action="store_true",
        help="启用 HTTP/2 多路复用（需目标支持，默认关闭）。可减少连接开销。",
    )
    scan_parser.add_argument(
        "--report-detail", "--report",
        dest="report_detail",
        choices=["full", "summary", "compact"],
        default="full",
        help="HTML 报告详细度：full / summary / compact（默认 full；--report 是同一参数的短名）。",
    )
    scan_parser.add_argument(
        "--report-max-findings",
        type=int,
        default=50,
        help="HTML 报告最多保留的漏洞条数（默认 50）。",
    )
    scan_parser.add_argument(
        "--report-max-evidence",
        type=int,
        default=5000,
        help="HTML 报告每条 evidence 的最大字符数（默认 5000）。",
    )
    scan_parser.add_argument(
        "--download-thirdparty",
        action="store_true",
        help="扫描前自动补齐缺失的第三方二进制工具（nuclei/ffuf/subfinder/interactsh-client/...）。"
             "等价于先执行  python scan.py setup --download-thirdparty。",
    )
    scan_parser.add_argument(
        "--force-download-thirdparty",
        action="store_true",
        help="扫描前强制重新下载所有第三方工具（对齐版本），含 nuclei 模板更新。",
    )
    scan_parser.add_argument(
        "--auth",
        help="认证态一站式参数：@文件=指令文件；**严格 Cookie 串**（k=v; k=v）=Cookie；其余=内联指令。"
             "与旧的 --cookie / --instruction / --instruction-file 等价（同时给会报错）。"
             "拿不准时用 --auth-kind 显式指定。",
    )
    scan_parser.add_argument(
        "--auth-kind",
        choices=["auto", "file", "cookie", "instruction"],
        default="auto",
        help="--auth 的判定方式（默认 auto）。指令里带 '=' 又不想被当 Cookie 时用 instruction。",
    )
    _ins_group = scan_parser.add_mutually_exclusive_group()
    _ins_group.add_argument(
        "--instruction",
        help="SP27: 内联扫描指令，可直接写账号密码（如: Login with email: admin@x.com, password: Pass123）。"
             "支持多账号/测试重点/排除项，凭据用于自动登录，不落日志。",
    )
    scan_parser.add_argument(
        "--cookie",
        help="内联 Cookie 直传（name=value; name=value），按目标域写入并优先于历史导出的 Cookie 文件生效",
    )
    _ins_group.add_argument(
        "--instruction-file",
        help="SP27: 指令文件路径（UTF-8 文本，含账号密码说明）。与 --instruction 二选一。",
    )

    setup_parser = subparsers.add_parser(
        "setup",
        help="初始化 / 下载第三方工具",
        description="下载 VULNCLAW 所需的第三方二进制工具到 thirdparty/ 目录。"
                    "首次 clone 后强烈建议先跑  python scan.py setup --download-thirdparty。",
        epilog="示例:\n"
               "  python scan.py setup --download-thirdparty           只补缺失项（推荐，最快）\n"
               "  python scan.py setup --download-thirdparty --force   强制重下（版本对齐/损坏修复）\n"
               "  python scan.py setup --download-thirdparty --no-templates   不自动更新 nuclei 模板",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    setup_parser.add_argument(
        "--download-thirdparty",
        action="store_true",
        help="下载/补齐 thirdparty/ 下的二进制工具（nuclei/ffuf/subfinder/httpx/interactsh-client/trivy）",
    )
    setup_parser.add_argument(
        "--force",
        action="store_true",
        help="强制重新下载（即使文件已存在也重下），用于修复损坏或版本升级",
    )
    setup_parser.add_argument(
        "--no-templates",
        action="store_true",
        help="下载完成后不自动跑 nuclei -update-templates（默认自动更新）",
    )

    code_parser = subparsers.add_parser(
        "code",
        help="代码审计",
        description="对代码仓库进行安全审计，支持多种语言和扫描深度。",
        epilog="示例:\n  vulnclaw code --repo ./myproject\n  vulnclaw code --repo ./myproject --lang java",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    code_parser.add_argument("--repo", required=True, help="代码仓库路径（本地目录或 Git URL）")
    code_parser.add_argument(
        "--lang",
        default="python",
        help="代码语言，默认 python。支持: python, java, javascript, go, php, csharp, ruby。",
    )

    subparsers.add_parser(
        "health",
        help="健康检查",
        description="检查 VULNCLAW 环境健康状态：依赖、工具、配置等。",
    )

    mcp_parser = subparsers.add_parser(
        "mcp",
        help="MCP 服务器（对外 AI 接口）",
        description="启动 MCP 服务器，或生成 AI 客户端配置，让 Cursor / Claude Desktop 等直接调用扫描器。",
        epilog="示例:\n"
               "  vulnclaw mcp serve                      以 stdio 模式启动（本机 AI 客户端用这个）\n"
               "  vulnclaw mcp http                       以 HTTP 模式启动（默认只听 127.0.0.1，外网连不进来）\n"
               "  vulnclaw mcp http --host 0.0.0.0 --token-file ./token.txt   对外开放（强制 token）\n"
               "  vulnclaw mcp token                      生成一个强随机 token\n"
               "  vulnclaw mcp install --client cursor    生成 Cursor 配置\n"
               "  vulnclaw mcp install --client cursor --write   直接写入（自动备份+合并）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mcp_sub = mcp_parser.add_subparsers(dest="mcp_command", required=True)

    mcp_sub.add_parser(
        "serve",
        help="stdio 模式启动（默认方式，供本机 AI 客户端调用）",
        description="以 stdio（stdin/stdout）传输 JSON-RPC，供装在本机的 AI 客户端调用。",
    )

    http_parser = mcp_sub.add_parser(
        "http",
        help="HTTP 模式启动（默认只听 127.0.0.1）",
        description="以 HTTP 传输 JSON-RPC。默认只监听本机（外网物理不可达，无需鉴权）；\n"
                    "一旦指定非本机地址（如 0.0.0.0），必须提供 token，否则拒绝启动。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    http_parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1（仅本机）")
    http_parser.add_argument("--port", type=int, default=8765, help="监听端口，默认 8765；填 0 则由系统分配随机端口")
    http_parser.add_argument("--token", help="鉴权 token；监听非本机地址时必填（会出现在进程列表，建议改用 --token-file）")
    http_parser.add_argument("--token-file", help="从文件读取 token（推荐：不进 shell 历史与进程列表）")
    http_parser.add_argument(
        "--allow-ip", action="append", default=None, metavar="CIDR",
        help="IP 白名单，可重复指定（如 --allow-ip 203.0.113.5 --allow-ip 10.0.0.0/8）；不指定则不限制",
    )
    http_parser.add_argument(
        "--trust-proxy", action="store_true",
        help="信任 X-Forwarded-For 头（仅在 HTTPS 反向代理之后才开；否则任何人都能伪造来源 IP）",
    )

    mcp_sub.add_parser(
        "token",
        help="生成一个强随机 token（32 字节 URL-safe）",
        description="生成用于 HTTP 模式鉴权的强随机 token。",
    )

    ban_parser = mcp_sub.add_parser(
        "banlist",
        help="查看/管理入侵检测封禁表",
        description="显示被入侵检测器封禁的 IP；可解封单个 IP 或清空整表（把自己锁死时的自救手段）。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  vulnclaw mcp banlist\n  vulnclaw mcp banlist --unban 203.0.113.5\n  vulnclaw mcp banlist --all",
    )
    ban_parser.add_argument("--unban", metavar="IP", help="解封指定 IP")
    ban_parser.add_argument("--all", action="store_true", help="清空整个封禁表")

    install_parser = mcp_sub.add_parser(
        "install",
        help="生成 AI 客户端配置",
        description="生成 MCP 客户端配置。默认只打印（手动粘贴）；加 --write 才写入，且会先备份再合并。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    install_parser.add_argument(
        "--client", default="generic", choices=["cursor", "claude-desktop", "generic"],
        help="目标客户端，默认 generic",
    )
    install_parser.add_argument(
        "--mode", default="stdio", choices=["stdio", "http"],
        help="连接方式：stdio=本机进程调用（默认），http=远程连接",
    )
    install_parser.add_argument("--http-url", help="http 模式下的服务地址，如 http://127.0.0.1:8765/mcp")
    install_parser.add_argument("--token", help="http 模式下的鉴权 token")
    install_parser.add_argument("--write", action="store_true", help="直接写入客户端配置文件（先备份 .bak 再合并）")

    verify_parser = subparsers.add_parser(
        "verify",
        help="验证网关：对任意扫描器输出（SARIF/JSON）做去伪存真",
        description="Verification Gateway：消费 Strix / nuclei / xray / SARIF 等任意扫描器的输出，\n"
                    "执行 去重合并 → 证据分诊 → 本地规则 → [可选]LLM 粗筛 → [可选]HTTP 重放探测 的验证链，\n"
                    "输出 verified SARIF + 防篡改审计凭证链（hash chain + 可选 HMAC）。",
        epilog="示例:\n"
               "  vulnclaw verify --input strix-output.sarif\n"
               "  vulnclaw verify --input findings.json --probe      # 附加 HTTP 重放探测\n"
               "  vulnclaw verify --input n.sarif --use-llm --receipt-key $RC_KEY\n"
               "  vulnclaw verify --input x.sarif --verify-only      # 只做收据审计校验\n"
               "  DANGEROUS_ALLOW=blind_repro vulnclaw verify --input x.sarif --blind-repro\n"
               "  DANGEROUS_ALLOW=blind_repro vulnclaw verify --input x.sarif --blind-repro"
               " --blind-sandbox  # 隔离环境复现",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    verify_parser.add_argument(
        "--input", required=True,
        help="输入文件：SARIF 2.1（含 runs/results）或 findings JSON（数组或 {\"findings\": [...]}）",
    )
    verify_parser.add_argument(
        "--output", default="",
        help="verified SARIF 输出路径（默认 <input>.verified.sarif）",
    )
    verify_parser.add_argument(
        "--receipt", default="",
        help="审计凭证链输出路径（默认 <output>.receipt.json）",
    )
    verify_parser.add_argument(
        "--receipt-key", default="",
        help="可选 HMAC 密钥：给凭证链加防伪造签名（同密钥 --verify-only 可验真）",
    )
    verify_parser.add_argument(
        "--probe", action="store_true",
        help="启用 HTTP 重放探测（基线 vs 载荷；默认关：零外呼，CI 安全）",
    )
    verify_parser.add_argument(
        "--use-llm", action="store_true",
        help="启用 LLM 粗筛（filter 档；默认关；失败自动跳过不阻断）",
    )
    verify_parser.add_argument(
        "--blind-repro", action="store_true",
        help="启用盲复现闸门：不看发现者推理/载荷，独立重打目标，打不中不进 verified 台账"
             "（需 danger 放行：--dangerous 或 DANGEROUS_ALLOW=blind_repro）",
    )
    verify_parser.add_argument(
        "--blind-sandbox", action="store_true",
        help="盲复现在隔离进程/容器内执行（docker 优先、不可用降级进程隔离）",
    )
    verify_parser.add_argument(
        "--blind-max", type=int, default=40,
        help="单轮盲复现目标上限（默认 40，超出标记 skipped 不惩罚）",
    )
    verify_parser.add_argument(
        "--source", default="",
        help="标注输入来源（strix/nuclei/xray/...）；SARIF 自动读取 tool 名",
    )
    verify_parser.add_argument(
        "--verify-only", action="store_true",
        help="跳过验证，只对 --input（verified SARIF）+ 凭证链做审计校验",
    )

    tools_parser = subparsers.add_parser(
        "tools",
        help="工具治理：目录/健康/完整性/调用审计",
        description="平台第六层能力：受管工具目录（版本钉定）+ 供应链完整性（SHA256 抽检/隔离）"
                    "+ 健康降级（坏工具自动绕过）+ 全量调用审计（tool_usage.jsonl + 治理事件哈希链）。",
        epilog="示例:\n  vulnclaw tools status\n  vulnclaw tools verify\n  vulnclaw tools audit\n"
               "  vulnclaw tools evidence --report report_x.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    tools_sub = tools_parser.add_subparsers(dest="tools_command", required=True)
    tools_sub.add_parser(
        "status",
        help="目录总览：每个工具的可用性/健康/完整性状态",
    )
    tools_sub.add_parser(
        "verify",
        help="强制全量 SHA256 完整性校验（不符即隔离并入审计链）",
    )
    tools_sub.add_parser(
        "audit",
        help="查看调用审计尾部 + 健康状态 + 治理事件链根",
    )
    _evidence_parser = tools_sub.add_parser(
        "evidence",
        help="核验扫描报告的证据 Merkle 根（报告被改动即失败，rc=0 一致 / rc=2 不一致）",
        description="独立核验 report_*.json 顶层的 evidence_root 是否与当前内容一致。\n"
                    "只读报告顶层 evidence_root；不依赖本平台的审计收据链（另一条链）。",
        epilog="示例:\n  vulnclaw tools evidence --report _runtime_cache/report_x.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _evidence_parser.add_argument(
        "--report", required=True, help="report_*.json 路径（扫描产出的 JSON 报告）",
    )

    bandit_report_parser = subparsers.add_parser(
        "bandit-report",
        help="RL 反馈飞轮：聚合 bandit_feedback.jsonl 为统计报表",
        description="读取 ContextualBandit 落盘的 JSONL 反馈样本，输出聚合报表（JSON + 文本）。",
        epilog="示例:\n  vulnclaw bandit-report --feed bandit_feedback.jsonl --out report.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    bandit_report_parser.add_argument("--feed", required=True, help="bandit_feedback.jsonl 路径")
    bandit_report_parser.add_argument("--out", default="", help="可选：JSON 报表输出路径（默认 stdout）")

    bandit_train_parser = subparsers.add_parser(
        "bandit-train",
        help="RL 反馈飞轮：用反馈样本训练轻量决策策略",
        description="基于真实 JSONL 样本训练决策策略（输出 bandit_policy.json）。",
        epilog="示例:\n  vulnclaw bandit-train --feed bandit_feedback.jsonl --out bandit_policy.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    bandit_train_parser.add_argument("--feed", required=True, help="bandit_feedback.jsonl 路径")
    bandit_train_parser.add_argument("--out", default="bandit_policy.json", help="策略输出路径（默认当前目录 bandit_policy.json）")

    archive_parser = subparsers.add_parser(
        "archive",
        help="SP18 商业化：把扫描报告归档为交付物（含 ARCHIVE.md，可选 zip）",
        description="归档报告 JSON/HTML/CSV 到 out-dir/<scan-id>/，生成 ARCHIVE.md 清单，可选整体打包 zip。",
        epilog="示例:\n  vulnclaw archive --scan-id S001 --report report.json --out-dir ./deliver --zip ./deliver/S001.zip",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    archive_parser.add_argument("--scan-id", required=True, help="扫描 ID（归档目录名）")
    archive_parser.add_argument("--report", required=True, help="报告 JSON 路径")
    archive_parser.add_argument("--out-dir", default=".", help="归档输出根目录（默认当前目录）")
    archive_parser.add_argument("--zip", default="", help="可选：额外打包 zip 的路径（默认不打包）")

    flywheel_parser = subparsers.add_parser(
        "flywheel",
        help="SP18 数据飞轮：聚合样本并重新训练策略（样本不足自动跳过）",
        description="扫描 feed 目录下 bandit_feedback*.jsonl，新增样本达到阈值即重训并写策略。",
        epilog="示例:\n  vulnclaw flywheel --feed ./bandit_feed --out bandit_policy.json --min-samples 10",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    flywheel_parser.add_argument("--feed", required=True, help="反馈样本目录（含 bandit_feedback*.jsonl）")
    flywheel_parser.add_argument("--out", default="bandit_policy.json", help="策略输出路径（默认 bandit_policy.json）")
    flywheel_parser.add_argument("--min-samples", type=int, default=10, help="重训最少新增样本数（默认 10）")

    autofix_parser = subparsers.add_parser(
        "autofix",
        help="SP22 自动修复：把确认漏洞转化为可应用代码补丁（默认 dry-run 不落盘）",
        description="基于报告 vulnerabilities 生成补丁计划（SQL 参数化 / XSS 转义 / 密钥环境化等），"
                    "默认只产出 patch 文件，--apply 才落盘，绝不自动 git 提交。",
        epilog="示例:\n  vulnclaw autofix --report report.json --out-dir ./patches\n"
               "  vulnclaw autofix --report report.json --out-dir ./patches --repo ./app --apply",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    autofix_parser.add_argument("--report", required=True, help="报告 JSON 路径")
    autofix_parser.add_argument("--out-dir", default=".", help="补丁输出目录（默认当前目录）")
    autofix_parser.add_argument("--repo", default="", help="源码仓库根目录（用于 --apply 落盘定位）")
    autofix_parser.add_argument("--apply", action="store_true", help="实际应用到源码（默认 dry-run 只统计）")

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="C3 增量基线：保存/比对扫描指纹（fail-closed，退出码 1=有变化 0=一致）",
        description="save 落盘当前扫描指纹；diff 比对当前 vs 基线，输出新增/修复候选/重开，"
                    "基线缺失时保守地把 current 全量视为新增（宁多报不漏报）。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    baseline_sub = baseline_parser.add_subparsers(dest="baseline_command", required=True)
    bs_save = baseline_sub.add_parser("save", help="保存当前扫描为基线")
    bs_save.add_argument("--target", default="", help="[当前未接线·留档兼容] 目标标识。core/baseline.py::save_baseline(scan_result, path) 无 target 形参，--out 缺省时已自行取报告指纹里的 target 落盘（_runtime_cache/baselines/<target>.json）⇒ 传本参数无任何效果。")
    bs_save.add_argument("--report", required=True, help="当前扫描报告 JSON 路径")
    bs_save.add_argument("--out", default="", help="输出基线路径（默认 _runtime_cache/baselines/<target>.json）")
    bs_diff = baseline_sub.add_parser("diff", help="比对当前 vs 基线")
    bs_diff.add_argument("--current", required=True, help="当前扫描报告 JSON 路径（- 表 stdin）")
    bs_diff.add_argument("--baseline", default="", help="基线 JSON 路径（缺省=无基线，全量视为新增）")
    bs_diff.add_argument("--json", action="store_true", help="输出完整 diff JSON 而非人读摘要")

    interop_parser = subparsers.add_parser(
        "interop",
        help="SP7 工具生态互导：多格式导入/导出（formats/import/export）",
        description="把外部生态 finding（Nuclei/ZAP/SARIF/CSV/原始 HTTP/JSON）导入为统一模型，"
                    "并链式导出为其它格式；全程离线、确定性、fail-closed。",
        epilog="示例:\n  vulnclaw interop formats\n"
               "  vulnclaw interop import nuclei_jsonl out.jsonl --export sarif\n"
               "  cat findings.jsonl | vulnclaw interop import jsonl - > unified.jsonl\n"
               "  vulnclaw interop export csv unified.jsonl",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    interop_sub = interop_parser.add_subparsers(dest="interop_command", required=True)
    iop_formats = interop_sub.add_parser("formats", help="打印支持矩阵（import/export 能力）")  # noqa: F841 - Assignment is used to trigger side effects or retain debugging clues
    iop_import = interop_sub.add_parser("import", help="把外部格式导入为统一 JSONL 或链式导出")
    iop_import.add_argument("fmt", help="输入格式（nuclei_jsonl/jsonl/vulnclaw_json/zap_json/sarif/csv/raw_http）")
    iop_import.add_argument("file", help="输入文件路径（- 表 stdin）")
    iop_import.add_argument("--export", dest="export_fmt", default="",
                            help="链式导出格式（默认输出统一 JSONL）")
    iop_export = interop_sub.add_parser("export", help="把统一 JSONL 导出为指定格式（stdout）")
    iop_export.add_argument("fmt", help="输出格式（jsonl/vulnclaw_json/csv/sarif/nuclei_jsonl/markdown）")
    iop_export.add_argument("file", help="输入统一 JSONL 文件路径（- 表 stdin）")

    authz_parser = subparsers.add_parser(
        "authz",
        help="签名授权书：验签 / 自签（把「授权」从提示词文案升级为可验证凭据）",
        description="Signed Authorization：对授权书（JSON + HMAC-SHA256 签名）做验签与自签。\n"
                    "授权书声明 issuer / subject / targets（域名 / CIDR 白名单）/ 有效期。\n"
                    "AUTHZ_REQUIRE=1 时，扫描开始前必须校验通过才放行（fail-closed）。",
        epilog="示例:\n"
               "  vulnclaw authz verify --file authz.json\n"
               "  vulnclaw authz sign --targets example.com,10.0.0.0/8 --out authz.json\n"
               "  AUTHZ_REQUIRE=1 AUTHZ_DOC_FILE=authz.json vulnclaw scan -t https://example.com",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    authz_sub = authz_parser.add_subparsers(dest="authz_command", required=True)
    _authz_verify = authz_sub.add_parser(
        "verify", help="验签 + 有效期检查 + 打印 targets 摘要（rc=0 通过 / rc=2 失败）",
    )
    _authz_verify.add_argument(
        "--file", default="", help="授权书 JSON 路径（缺省读 AUTHZ_DOC_FILE）",
    )
    _authz_sign = authz_sub.add_parser(
        "sign", help="用环境变量 AUTHZ_HMAC_KEY 签发一份授权书（运维 / 测试自签）",
    )
    _authz_sign.add_argument(
        "--targets", required=True,
        help="目标白名单（逗号分隔：域名 / *.通配域 / CIDR / 精确 IP）",
    )
    _authz_sign.add_argument("--issuer", default="", help="签发方（授权方 / 客户 / 项目属主）")
    _authz_sign.add_argument("--subject", default="", help="被授权方（执行扫描的主体）")
    _authz_sign.add_argument("--days", type=int, default=30, help="有效期天数（默认 30）")
    _authz_sign.add_argument(
        "--not-before", dest="not_before", default="", help="生效时刻（ISO8601，缺省=现在）",
    )
    _authz_sign.add_argument("--out", default="", help="把授权书写入该路径（缺省只打印到 stdout）")


    # 2026-10-18 (APTS TP domain landing): disclosure - four self-certification entries for disclosure/retention/sovereignty/intelligence quality.
    disclosure_parser = subparsers.add_parser(
        "disclosure",
        help="披露与保留自证：基座模型披露 / 数据保留策略 / 出网与主权 / 情报质量",
        description="Disclosure & retention self-evidence（APTS TP 域）。" + "\n"
                    + "models: 打印当前基座模型披露记录（provider / 模型池 / 任务路由 / 降级阶梯 / 能力基线），" + "\n"
                    + "        可与上一版记录做再证明（--attest），差异属实质变更时 rc=1。" + "\n"
                    + "retention: 打印 _runtime_cache 各类产物的保留期与清理入口；--compact 真正执行无损合并归档。" + "\n"
                    + "sovereignty: 盘点所有出网面（模型推理 / 情报同步 / OOB / 告警 / 指标）与法域归类，如实报告数据驻留现状。" + "\n"
                    + "feed-qa: 情报索引质量门（条数 / 重复率 / 组件可抽率 / 严重度分布 / 索引新鲜度）。",
        epilog="示例:" + "\n"
               "  vulnclaw disclosure models" + "\n"
               "  vulnclaw disclosure models --attest prev.json --receipt att.json --fail-on-material" + "\n"
               "  vulnclaw disclosure retention" + "\n"
               "  vulnclaw disclosure retention --compact --dry-run" + "\n"
               "  vulnclaw disclosure sovereignty" + "\n"
               "  vulnclaw disclosure feed-qa --strict",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    disclosure_sub = disclosure_parser.add_subparsers(dest="disclosure_command", required=True)

    _disc_models = disclosure_sub.add_parser(
        "models", help="基座模型披露记录；--attest 与上一版对比并可落再证明凭证",
    )
    _disc_models.add_argument(
        "--attest", default="",
        help="上一版披露 JSON 路径（先存档再改配置，用它对比出改了什么）",
    )
    _disc_models.add_argument(
        "--receipt", default="",
        help="再证明凭证输出路径（hash chain，可选 HMAC 签名）",
    )
    _disc_models.add_argument(
        "--secret", default="", help="凭证 HMAC 密钥（默认不签名）",
    )
    _disc_models.add_argument(
        "--fail-on-material", dest="fail_on_material", action="store_true",
        help="检测到实质变更时 rc=1（供 CI 卡门禁）",
    )

    _disc_ret = disclosure_sub.add_parser(
        "retention",
        help="数据保留策略与清理入口；--compact 执行无损合并归档（可先建销毁凭证）",
    )
    _disc_ret.add_argument(
        "--compact", action="store_true",
        help="真正执行 compact_runtime_artifacts（缺省只打印策略，不动文件）",
    )
    _disc_ret.add_argument(
        "--dry-run", dest="dry_run", action="store_true",
        help="与 --compact 连用：只报待清理清单，不删任何文件",
    )
    _disc_ret.add_argument(
        "--inventory", dest="inventory", action="store_true",
        help="附带 _runtime_cache 现状盘点（按目录统计冷/热文件）",
    )
    _disc_ret.add_argument(
        "--receipt", default="", help="销毁凭证输出路径（--compact 时先建链再删）",
    )
    _disc_ret.add_argument(
        "--secret", default="", help="凭证 HMAC 密钥（默认不签名）",
    )

    disclosure_sub.add_parser(
        "sovereignty", help="出网面与数据驻留现状盘点（不给合规结论，只给事实与收口手段）",
    )

    _disc_feed = disclosure_sub.add_parser(
        "feed-qa", help="情报索引质量门（--strict 时不合格 rc=1）",
    )
    _disc_feed.add_argument(
        "--index-dir", dest="index_dir", default="", help="索引目录（缺省用内置路径）",
    )
    _disc_feed.add_argument(
        "--strict", action="store_true", help="不合格时 rc=1（缺省只报告不阻断）",
    )

    ledger_parser = subparsers.add_parser(
        "ledger",
        help="策略判定台账：verify（默认，验 hash 链）/ show（读最近判定）/ stats（概况）",
        description="Policy ledger self-verification（写→验闭环）。"
                    "台账记录每一次 allow/deny 判定（scope / egress / ssrf / danger / "
                    "compliance / budget / kill），append-only 且逐行 hash 串链；"
                    "本命令提供独立核验入口。\n"
                    "verify: 重算每行哈希并沿 prev 链 + seq 连续性校验（覆盖全部前代）。"
                    "一致 rc=0；被改 / 断链 rc=1；从不出账按真空一致 rc=0"
                    "（--require-existing 可改为 rc=1）。\n"
                    "show:   打印最近 N 条判定（默认 50，跨代、老→新）。\n"
                    "stats:  打印路径 / 行数 / 字节 / 前代数 / 链锚概况。",
        epilog="示例:\n"
               "  vulnclaw ledger verify\n"
               "  vulnclaw ledger verify --require-existing   # CI 门禁：没台账也算失败\n"
               "  vulnclaw ledger show --limit 20\n"
               "  vulnclaw ledger stats\n"
               "  vulnclaw ledger verify --path ./_runtime_cache/audit/policy_ledger.jsonl",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ledger_sub = ledger_parser.add_subparsers(dest="ledger_command")

    _led_verify = ledger_sub.add_parser(
        "verify", help="核验台账 hash 链（默认动作）",
    )
    _led_verify.add_argument(
        "--path", default="",
        help="台账路径覆盖（缺省 _runtime_cache/audit/policy_ledger.jsonl）",
    )
    _led_verify.add_argument(
        "--require-existing", dest="require_existing", action="store_true",
        help="台账不存在时也判失败（rc=1）；缺省按真空一致 rc=0",
    )

    _led_show = ledger_sub.add_parser("show", help="打印最近 N 条判定")
    _led_show.add_argument("--limit", type=int, default=50, help="显示条数，默认 50")
    _led_show.add_argument(
        "--path", default="", help="台账路径覆盖（缺省内置路径）",
    )

    _led_stats = ledger_sub.add_parser("stats", help="台账概况（路径/行数/前代数/链锚）")
    _led_stats.add_argument(
        "--path", default="", help="台账路径覆盖（缺省内置路径）",
    )

    # ------------------------------------------------------------------
    # It is equivalent to "declared but never reached" (governance plan §8 known failure history type). This subcommand is responsible for connection.
    # ------------------------------------------------------------------
    rank_parser = subparsers.add_parser(
        "rank",
        help="LLM 影子排序：shadow（给建议阅读顺序+解释）/ evaluate（离线 NDCG@k）",
        description="LLM finding ranking（**影子层**，不改变生产排序）。"
                    "`core/model_disclosure.py` 的 never_delegated 明示"
                    "「结论落库与报告排序永不委托模型」，所以本命令只产出"
                    "「建议顺序 + 解释」供人工对比，输出里 "
                    "production_order_changed 恒为 false。\n"
                    "shadow:   读报告 JSON，输出影子顺序；模型不可用时降级为输入原序"
                    "（rc 仍为 0，降级原因在 degraded_reason）。\n"
                    "evaluate: 用人工标注算 NDCG@k；标注量 < 50 时**不给数值**"
                    "（小样本 NDCG 是噪声）。",
        epilog="示例:\n"
               "  vulnclaw rank shadow --input report.json --out shadow.json\n"
               "  vulnclaw rank shadow --input report.json --require-applied  # CI：必须真排出\n"
               "  vulnclaw rank evaluate --ranked shadow.json --relevance labels.json --k 10",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rank_sub = rank_parser.add_subparsers(dest="rank_command")

    _rank_shadow = rank_sub.add_parser("shadow", help="生成影子排序建议（默认动作）")
    _rank_shadow.add_argument("--input", required=True,
                              help="扫描报告 JSON（或 findings 数组）")
    _rank_shadow.add_argument("--out", default="", help="结果写入路径（缺省只打印）")
    _rank_shadow.add_argument("--model", default="", help="指定模型（缺省走配置）")
    _rank_shadow.add_argument("--max-items", dest="max_items", type=int, default=60,
                              help="送模型的最大条数，默认 60（超出直接降级不送模型）")
    _rank_shadow.add_argument("--require-applied", dest="require_applied",
                              action="store_true",
                              help="降级时判失败（rc=1）；缺省按设计的确定性降级 rc=0")

    _rank_eval = rank_sub.add_parser("evaluate", help="离线标注评测 NDCG@k")
    _rank_eval.add_argument("--ranked", required=True,
                            help="shadow 的输出 JSON（或 finding_id 数组）")
    _rank_eval.add_argument("--relevance", required=True,
                            help="人工标注 {finding_id: 分数} 的 JSON")
    _rank_eval.add_argument("--k", type=int, default=10, help="NDCG@k 的 k，默认 10")

    args = parser.parse_args(argv)


    if args.command == "scan":
        # True ⇒ sys.exit(2) (fail-closed) for unauthorized certificate / signature failure / target boundary violation.
        _authz_scan_gate(str(getattr(args, "target", "") or ""))
        fwd = ["-t", args.target,
               "--initial-qps", str(args.initial_qps),
               "--max-tasks", str(args.max_tasks)]
        for _art in (getattr(args, "artifact", None) or []):
            fwd += ["--artifact", _art]
        if getattr(args, "profile", ""):
            fwd += ["--profile", args.profile]
        if getattr(args, "adaptive", False):
            fwd += ["--adaptive"]
        # --mode dag is the documented spelling; --dag kept as a hidden alias.
        _mode = str(getattr(args, "mode", "default") or "default")
        if bool(args.dag) and _mode == "default":
            # Two spellings, opposite meanings: silently picking dag hides a typo
            # (review F8). Make the user say which one they meant.
            print("❌ --dag 与 --mode default 冲突：要 dag 就写 --mode dag（或只写 --dag），"
                  "要常规编排就删掉 --dag", file=sys.stderr)
            sys.exit(2)
        if getattr(args, "handoff", False):
            print("ℹ️ --handoff 已生效：扫描收尾 phases_report 自动导出移交包（开关 HANDOFF_ENABLED）；"
                  "裁决回灌用 --handoff-feedback <file>", file=sys.stderr)
        # R146: 外部裁决回灌——环境变量优先于 .env（settings 双源，env 优先）
        _hfb = str(getattr(args, "handoff_feedback", "") or "").strip()
        if _hfb:
            if not os.path.isfile(_hfb):
                print(f"❌ --handoff-feedback 文件不存在: {_hfb}", file=sys.stderr)
                sys.exit(2)
            os.environ["HANDOFF_FEEDBACK"] = _hfb
            print(f"📥 [handoff-feedback] 外部裁决回灌已启用: {_hfb}", file=sys.stderr)
        _dag = bool(args.dag) or _mode == "dag"
        if _dag:
            fwd += ["--dag", "--agents", str(args.agents)]
        elif int(getattr(args, "agents", 3) or 3) != 3:
            # --agents without dag mode would be silently dropped (review F5).
            print("⚠️ --agents 仅在 dag 模式生效；当前 mode=default，已忽略", file=sys.stderr)
        if args.deep:
            fwd += ["--deep"]
        if getattr(args, "agent_coordinator", False):
            fwd += ["--agent-coordinator"]
        if args.dangerous:
            fwd += ["--dangerous"]
        if getattr(args, "resume_scan", False):
            fwd += ["--resume-scan"]
        if getattr(args, "diff", False):
            fwd += ["--diff"]
        if getattr(args, "cookie", None):
            fwd += ["--cookie", args.cookie]
        # 2026-09-29: `--replay` must be explicitly forwarded - this is a **whitelist** parameter composition here,
        if getattr(args, "replay", ""):
            fwd += ["--replay", args.replay]
        if getattr(args, "no_proxy", False):
            fwd += ["--no-proxy"]
        if getattr(args, "no_passive", False):
            fwd += ["--no-passive"]
        if args.proxy:
            fwd += ["--proxy", args.proxy]
        if args.metrics_port:
            fwd += ["--metrics-port", str(args.metrics_port)]
        if args.http2:
            fwd += ["--http2"]
        fwd += [
            "--report-detail", args.report_detail,
            "--report-max-findings", str(args.report_max_findings),
            "--report-max-evidence", str(args.report_max_evidence),
        ]
        # One-stop auth flag. Classification is strict on purpose: a login
        # instruction routinely contains "=" (email=admin@x.com), and treating any
        # "=" as a cookie silently downgraded a real instruction (review F2).
        _auth = str(getattr(args, "auth", "") or "").strip()
        if _auth and any(x is not None for x in (args.instruction, args.instruction_file,
                                                 getattr(args, "cookie", None))):
            # Truthiness would let --instruction "" slip through (review F3).
            print("❌ --auth 不能与 --cookie / --instruction / --instruction-file 同时使用（选一种写法）",
                  file=sys.stderr)
            sys.exit(2)
        if _auth:
            _kind, _val = _classify_auth(_auth, str(getattr(args, "auth_kind", "auto") or "auto"))
            if _kind == "file":
                if not os.path.isfile(_val):
                    print(f"❌ 指令文件不存在或不是文件: {_val}"
                          f"（若这是内联指令，请用 --auth-kind instruction 或改传 --instruction）",
                          file=sys.stderr)
                    sys.exit(2)
                fwd += ["--instruction-file", _val]
            elif _kind == "cookie":
                fwd += ["--cookie", _val]
            else:
                fwd += ["--instruction", _val]
        if args.instruction:
            fwd += ["--instruction", args.instruction]
        if args.instruction_file:
            if not os.path.exists(args.instruction_file):
                print(f"❌ 指令文件不存在: {args.instruction_file}")
                sys.exit(2)
            fwd += ["--instruction-file", args.instruction_file]
        if getattr(args, "download_thirdparty", False) or getattr(args, "force_download_thirdparty", False):
            from vulnclaw.core.utils import download_thirdparty_tools
            only_missing = not getattr(args, "force_download_thirdparty", False)
            ok, fail = download_thirdparty_tools(only_missing=only_missing, update_nuclei_templates=True)
            if fail > 0 and not only_missing:
                # Failure still occurs in forced mode, blocking the scan
                print(f"❌ 强制下载仍有 {fail} 项失败，终止扫描。可单独重试  python scan.py setup --download-thirdparty --force")
                sys.exit(2)
        _run_scan_main(fwd)
    elif args.command == "setup":
        if not getattr(args, "download_thirdparty", False):
            print("# 没指定操作。用法示例：")
            print("   python scan.py setup --download-thirdparty            只补缺失项（推荐）")
            print("   python scan.py setup --download-thirdparty --force    强制重下")
            print("   python scan.py setup --download-thirdparty --no-templates   下载工具但跳过 nuclei 模板同步")
            sys.exit(1)
        from vulnclaw.core.utils import download_thirdparty_tools
        only_missing = not getattr(args, "force", False)
        update_tpl = not getattr(args, "no_templates", False)
        _ok, _fail = download_thirdparty_tools(only_missing=only_missing, update_nuclei_templates=update_tpl)
        sys.exit(0 if _fail == 0 else 3)
    elif args.command == "code":
        _run_scan_main(["--code", "--repo", args.repo, "--lang", args.lang])
    elif args.command == "health":
        _run_scan_main(["--health"])
    elif args.command == "mcp":
        sys.exit(_run_mcp(args))
    elif args.command == "verify":
        import asyncio
        import json

        from vulnclaw.core.verification_gateway import run_gateway, verify_gateway_output

        if args.verify_only:
            result = verify_gateway_output(
                output_path=args.input,
                receipt_path=args.receipt or "",
                secret=args.receipt_key or "",
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            sys.exit(0 if result.get("ok") else 2)
        result = asyncio.run(run_gateway(
            input_path=args.input,
            output_path=args.output or "",
            receipt_path=args.receipt or "",
            probe=bool(args.probe),
            use_llm=bool(args.use_llm),
            source=args.source or "",
            receipt_key=args.receipt_key or "",
            blind_repro=bool(getattr(args, "blind_repro", False)),
            blind_sandbox=bool(getattr(args, "blind_sandbox", False)),
            blind_max=int(getattr(args, "blind_max", 40) or 40),
        ))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        sys.exit(0 if result.get("ok") else 2)
    elif args.command == "tools":
        sys.exit(_run_tools(args))
    elif args.command == "bandit-report":
        from vulnclaw.ai.orchestration import bandit_report
        sys.exit(bandit_report.main(["--feed", args.feed, "--out", args.out]) or 0)
    elif args.command == "bandit-train":
        from vulnclaw.ai.orchestration import bandit_train
        sys.exit(bandit_train.main(["--feed", args.feed, "--out", args.out]) or 0)
    elif args.command == "archive":
        import json

        from vulnclaw.core.archive import build_scan_archive, zip_archive
        with open(args.report, "r", encoding="utf-8") as _rf:
            data = json.load(_rf)
        arch = build_scan_archive(args.scan_id, data, args.out_dir)
        print("archive:", arch)
        if args.zip:
            z = zip_archive(arch, args.zip)
            print("zip:", z)
        sys.exit(0)
    elif args.command == "flywheel":
        import json

        from vulnclaw.ai.orchestration.bandit_flywheel import run_flywheel
        res = run_flywheel(args.feed, args.out, min_new_samples=args.min_samples)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res.get("ran") else 1)
    elif args.command == "autofix":
        from vulnclaw.core.autofix import main as autofix_main
        _extra = ["--apply"] if getattr(args, "apply", False) else []
        sys.exit(autofix_main(["--report", args.report, "--out-dir", args.out_dir,
                               "--repo", args.repo] + _extra) or 0)
    elif args.command == "baseline":
        import json

        from vulnclaw.core import baseline as _bl
        if args.baseline_command == "save":
            with open(args.report, "r", encoding="utf-8") as _fh:
                _data = json.load(_fh)
            _out = _bl.save_baseline(_data, args.out)
            print("baseline saved:", _out)
            sys.exit(0)
        # diff
        if args.current == "-":
            _cur = json.load(sys.stdin)
        else:
            with open(args.current, "r", encoding="utf-8") as _fh:
                _cur = json.load(_fh)
        _base = None
        if args.baseline:
            if not os.path.isfile(args.baseline):
                print(f"基线文件不存在: {args.baseline}", file=sys.stderr)
                sys.exit(2)
            with open(args.baseline, "r", encoding="utf-8") as _fh:
                _base = json.load(_fh)
        _diff = _bl.compare_with_baseline(_cur, _base)
        if args.json:
            print(json.dumps(_diff, ensure_ascii=False, indent=2))
        else:
            print(_bl.diff_summary_text(_diff))
        sys.exit(1 if _bl.diff_has_changes(_diff) else 0)
    elif args.command == "authz":
        sys.exit(_run_authz(args))
    elif args.command == "interop":
        sys.exit(_run_interop(args))
    elif args.command == "disclosure":
        sys.exit(_run_disclosure(args))
    elif args.command == "ledger":
        sys.exit(_run_ledger(args))
    elif args.command == "rank":
        sys.exit(_run_rank(args))
