# -*- coding: utf-8 -*-
"""主机侧取证只读采集器守卫（``modules/forensics/host_collector.py``，P0-2）。

覆盖工作单要求的五项 + 接线：

1. **Windows 事件解析**：喂 ``wevtutil /f:xml`` 样例（含默认命名空间），
   断言 4 类 EventID 都进时间线、字段取自 ``EventData/Data``；
2. **只读证据**：命令行里只有查询子命令，**没有** ``cl``/``clear-log``/``/c:``，
   且变更类子命令会被闸门直接拒绝；
3. **无权限 / 文件缺失 ⇒ SKIPPED + 明确原因**，不抛；
4. **坏数据容错**：空输出 / 非 XML / 半截 XML ⇒ 不抛；
5. **接线**：时间线真的能被 ``playbook_ir`` 消费（删掉接线必红）；
6. 模块内**不得直连 subprocess**（治理约定：直连会撞棘轮守卫，src 档 40 无余量）；
7. **生产接线**（2026-10-10 新增）：报告相位真的调用采集器（防"孤岛"回归），
   且不可用/无权限的原因被**照实带出**、不被接线层吞掉。

⚠️ 诚实边界：本机是 Windows，``parse_wtmp`` 按 x86_64 glibc 的 384 字节布局解析，
**没有真实 wtmp 可供验证**，这里只用合成记录覆盖（见该用例 docstring）。
"""
import asyncio
import struct

import pytest


# ============================================================
# 样例：wevtutil /f:xml 的真实形态（默认命名空间 + EventData/Data）
# ============================================================
def _win_event_xml(event_id: int, time_value: str, **data: str) -> str:
    payload = "".join(f'      <Data Name="{k}">{v}</Data>\n' for k, v in data.items())
    return (
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "    <System>\n"
        '      <Provider Name="Microsoft-Windows-Security-Auditing"/>\n'
        f"      <EventID>{event_id}</EventID>\n"
        f'      <TimeCreated SystemTime="{time_value}"/>\n'
        "      <EventRecordID>7788</EventRecordID>\n"
        "    </System>\n"
        "    <EventData>\n"
        f"{payload}"
        "    </EventData>\n"
        "  </Event>\n"
    )


SAMPLE_WIN_XML = (
    '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
    "<Events>\n"
    + _win_event_xml(4624, "2026-10-10T01:02:03.000Z",
                     TargetUserName="alice", IpAddress="10.0.0.5")
    + _win_event_xml(4625, "2026-10-10T01:02:09.000Z",
                     TargetUserName="root", IpAddress="10.0.0.9")
    + _win_event_xml(4672, "2026-10-10T01:03:00.000Z", SubjectUserName="alice")
    + _win_event_xml(4720, "2026-10-10T01:04:00.000Z", TargetUserName="backdoor")
    + "</Events>\n"
)

SAMPLE_AUTH_LOG = (
    "Oct 10 01:02:03 host sshd[1]: Failed password for invalid user admin from 10.0.0.9 port 5 ssh2\n"
    "Oct 10 01:02:04 host sshd[2]: Accepted password for alice from 10.0.0.5 port 6 ssh2\n"
    "Oct 10 01:03:00 host sudo: alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash\n"
    "Oct 10 01:04:00 host useradd[3]: new user: name=backdoor, UID=1001, GID=1001\n"
)


# ============================================================
# 1. Windows 事件解析
# ============================================================
def test_windows_events_are_parsed_into_timeline():
    from vulnclaw.modules.forensics import host_collector as hc

    events = hc.parse_windows_events_xml(SAMPLE_WIN_XML, session_id="S1")

    assert [e["kind"] for e in events] == [
        "logon_success", "logon_failure", "privilege_assigned", "user_created",
    ]
    assert [e["event_id"] for e in events] == [4624, 4625, 4672, 4720]
    assert events[0]["actor"] == "alice"
    assert events[0]["time"] == "2026-10-10T01:02:03.000Z"
    assert all(e["scan_session_id"] == "S1" for e in events), "时间线必须与 scan session 关联"


def test_windows_collector_parses_real_tool_output(monkeypatch):
    """走完整 `collect_host_timeline`（run_tool 用桩，其余全真）。"""
    from vulnclaw.modules.forensics import host_collector as hc

    seen: list = []

    async def _ok(name, args=None, timeout=None, **_kw):
        seen.append((name, list(args or [])))
        return {"success": True, "returncode": 0, "stdout": SAMPLE_WIN_XML,
                "stderr": "", "cmd": name}

    monkeypatch.setattr("vulnclaw.core.tool_registry.tool_available", lambda _n: True)
    monkeypatch.setattr("vulnclaw.core.tool_registry.run_tool", _ok)

    tl = asyncio.run(hc.collect_host_timeline("S10", platform="windows"))

    assert tl["status"] == "OK"
    assert tl["counts"]["events"] == 4
    assert tl["platform"] == "windows"
    assert seen and seen[0][0] == "wevtutil", "必须经 run_tool 调用 wevtutil"


# ============================================================
# 2. 只读证据（工作单明确要求：断言没有任何写操作）
# ============================================================
def test_wevtutil_args_are_read_only():
    from vulnclaw.modules.forensics import host_collector as hc

    args = hc.build_wevtutil_args()
    assert args[0] == "qe", f"只读查询必须是 qe，实际 {args[0]!r}"

    lowered = [a.strip().lower() for a in args]
    assert not [a for a in lowered if a in hc.WEVTUTIL_MUTATING_SUBCOMMANDS], (
        f"命令行里出现了变更类子命令（会改变现场）：{args}"
    )
    assert not [a for a in lowered if a.startswith("/c:")], (
        f"命令行里出现了 /c: 类参数：{args}"
    )
    assert "clear-log" not in " ".join(lowered)
    # 查询条件必须真的限定在我们关心的 4 类事件上
    joined = " ".join(args)
    for event_id in hc.WIN_SECURITY_EVENT_IDS:
        assert str(event_id) in joined, f"查询条件里缺 EventID={event_id}"


@pytest.mark.parametrize("bad_args", [
    ["cl", "Security"],                    # 清日志
    ["clear-log", "Security"],
    ["ep", "Security", "dump.evtx"],       # 导出到文件 = 落盘
    ["sl", "Security", "/e:true"],         # 改日志属性
    ["um", "manifest.xml"],
    ["qe", "Security", "/c:20"],           # /c: 不属于只读语义
    ["dd", "Security"],                    # 不在白名单里的一律拒
])
def test_mutating_wevtutil_command_is_refused(bad_args):
    """只读闸门：变更/落盘语义的命令行必须**拒绝执行**，不是"尽力而为"。"""
    from vulnclaw.modules.forensics import host_collector as hc

    with pytest.raises(ValueError):
        hc.guard_readonly_args(bad_args)


# ============================================================
# 3. 无权限 / 文件缺失 ⇒ SKIPPED（不崩、不伪造）
# ============================================================
def test_access_denied_degrades_to_skipped(monkeypatch):
    from vulnclaw.modules.forensics import host_collector as hc

    async def _denied(_name, args=None, timeout=None, **_kw):
        return {"success": False, "returncode": 1, "stdout": "",
                "stderr": "Access is denied.", "cmd": "wevtutil"}

    monkeypatch.setattr("vulnclaw.core.tool_registry.tool_available", lambda _n: True)
    monkeypatch.setattr("vulnclaw.core.tool_registry.run_tool", _denied)

    tl = asyncio.run(hc.collect_host_timeline("S2", platform="windows"))

    assert tl["status"] == "SKIPPED"
    assert "权限" in tl["reason"], f"SKIPPED 必须给出人话原因，实际 {tl['reason']!r}"
    assert tl["events"] == [], "无权限时不得产出任何（伪造的）事件"


def test_missing_linux_logs_degrade_to_skipped(tmp_path):
    from vulnclaw.modules.forensics import host_collector as hc

    missing = tmp_path / "nope-auth.log"
    tl = asyncio.run(hc.collect_host_timeline(
        "S5", platform="linux", log_paths=[str(missing)], wtmp_paths=[],
    ))

    assert tl["status"] == "SKIPPED"
    assert "nope-auth.log" in tl["reason"], "原因里必须点名缺哪个文件"


def test_unknown_platform_degrades_to_skipped():
    from vulnclaw.modules.forensics import host_collector as hc

    tl = asyncio.run(hc.collect_host_timeline("S9", platform="solaris"))

    assert tl["status"] == "SKIPPED"
    assert "solaris" in tl["reason"]


# ============================================================
# 4. 坏数据容错
# ============================================================
@pytest.mark.parametrize("bad", [
    "",
    "    ",
    "not xml at all",
    "<Events><Event>",                       # 半截 XML（真实会被截断的形态）
    "<Events></Events>",                     # 合法但零事件
])
def test_bad_xml_never_raises(bad):
    from vulnclaw.modules.forensics import host_collector as hc

    assert hc.parse_windows_events_xml(bad, session_id="S3") == []


@pytest.mark.parametrize("bad", [b"", b"\x00" * 10, b"garbage-bytes"])
def test_bad_wtmp_never_raises(bad):
    from vulnclaw.modules.forensics import host_collector as hc

    assert hc.parse_wtmp(bad, session_id="S3") == []


# ============================================================
# 5. Linux 侧（本机是 Windows，用自造样例文件**真跑一次**）
# ============================================================
def test_linux_auth_log_is_parsed():
    from vulnclaw.modules.forensics import host_collector as hc

    events = hc.parse_linux_auth_text(SAMPLE_AUTH_LOG, session_id="S4")

    assert [e["kind"] for e in events] == [
        "logon_failure", "logon_success", "privilege_use", "user_created",
    ]
    assert events[0]["actor"] == "admin"
    assert events[1]["actor"] == "alice"
    assert (events[1].get("extra") or {}).get("ip") == "10.0.0.5"


def test_linux_collector_runs_on_a_real_sample_file(tmp_path):
    """工作单要求：Linux 侧用**自造样例文件真跑一次**（不能只测函数）。"""
    from vulnclaw.modules.forensics import host_collector as hc

    log = tmp_path / "auth.log"
    log.write_text(SAMPLE_AUTH_LOG, encoding="utf-8")

    tl = asyncio.run(hc.collect_host_timeline(
        "S6", platform="linux", log_paths=[str(log)], wtmp_paths=[],
    ))

    assert tl["status"] == "OK"
    assert tl["platform"] == "linux"
    assert tl["counts"]["events"] == 4
    assert tl["scan_session_id"] == "S6"


def test_wtmp_records_are_parsed():
    """解析合成 wtmp 记录（384 字节，x86_64 glibc 布局）。

    ⚠️ 诚实边界：**没有真实 wtmp 可验**（本机 Windows）。这条用例只证明解析器
    与自己声明的布局自洽，**不能**证明它对真实 wtmp 一定正确 —— 后者需要一台
    Linux 机器复核，已写进模块 docstring。
    """
    from vulnclaw.modules.forensics import host_collector as hc

    rec = bytearray(384)
    struct.pack_into("<h", rec, 0, 7)          # ut_type = USER_PROCESS
    rec[44:44 + 5] = b"alice"
    rec[76:76 + 7] = b"10.0.0.5"
    struct.pack_into("<i", rec, 340, 1750000000)

    events = hc.parse_wtmp(bytes(rec), session_id="S7")

    assert len(events) == 1
    assert events[0]["actor"] == "alice"
    assert events[0]["kind"] == "session_open"
    assert "10.0.0.5" in events[0]["detail"]


# ============================================================
# 6. 接线：时间线必须真的能被 playbook_ir 消费
# ============================================================
def _timeline_with_url() -> dict:
    return {
        "version": "host-timeline-1",
        "scan_session_id": "S8",
        "platform": "linux",
        "status": "OK",
        "reason": "",
        "counts": {"events": 1},
        "events": [{
            "scan_session_id": "S8",
            "source": "auth.log",
            "kind": "logon_failure",
            "time": "Oct 10 01:02:03",
            "event_id": None,
            "actor": "admin",
            "detail": "POST http://t.example.com/login 被拒",
            "url": "http://t.example.com/login",
            "extra": {},
        }],
    }


def test_timeline_reaches_playbook_ir():
    """接线测试：`ir_from_timeline` 必须真的把时间线交给 `playbooks_to_ir`。

    删掉 `ir_from_timeline` 里那行 `return playbooks_to_ir(...)`，这条必红
    （会变成空 endpoints）。
    """
    from vulnclaw.modules.forensics import host_collector as hc

    ir = hc.ir_from_timeline(_timeline_with_url(), "http://t.example.com")

    assert ir.get("endpoints"), f"时间线没有进入 playbook_ir（接线断了）：{ir}"
    assert any("login" in str(ep.get("path", "")) for ep in ir["endpoints"]), ir
    assert ir.get("source") == "b3-playbook", "产物必须是 playbook_ir 生成的 IR"


def test_timeline_without_url_yields_empty_ir():
    """没有 URL 的事件**不进** IR —— 主机内部事件没有"端点"概念，不伪造 endpoint。"""
    from vulnclaw.modules.forensics import host_collector as hc

    tl = _timeline_with_url()
    tl["events"][0]["url"] = ""
    tl["events"][0]["detail"] = "Failed password for admin from 10.0.0.9"

    ir = hc.ir_from_timeline(tl, "http://t.example.com")
    assert ir.get("endpoints") == []


# ============================================================
# 7. 治理约定：不得直连 subprocess
# ============================================================
def test_module_uses_run_tool_not_subprocess():
    """不得直连 subprocess —— 口径与 `test_tool_wiring_regressions` 的棘轮守卫一致。

    ⚠️ **必须用 AST 数调用，不能查文本**：本模块 docstring 里就写着"不直连
    subprocess"，文本断言会被自己的文档判红（第一次写这条时正是这么翻车的）。
    这类"把注释当代码"的假红，正是本仓库反复记录的守卫坑。
    """
    import ast
    import inspect

    from vulnclaw.modules.forensics import host_collector as hc

    src = inspect.getsource(hc)
    offenders = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            offenders += [a.name for a in node.names if a.name == "subprocess"]
        elif isinstance(node, ast.ImportFrom):
            if node.module == "subprocess":
                offenders.append("from subprocess import ...")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("create_subprocess_exec", "create_subprocess_shell"):
                offenders.append(node.func.attr)
            elif (
                node.func.attr in ("run", "Popen", "check_output", "check_call", "call")
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                offenders.append(f"subprocess.{node.func.attr}")

    assert not offenders, f"取证采集必须走 run_tool，不许直连 subprocess：{offenders}"
    assert "run_tool(" in src, "采集必须经 run_tool（治理网只挂在它上面）"


# ============================================================
# 8. 生产调用点（防"孤岛"回归）—— 2026-10-10 新增
# ============================================================
def test_report_phase_is_a_real_production_call_site():
    """**生产接线守卫**：报告相位必须真的调用主机取证采集器。

    事故（2026-10-10 复核）：该模块此前**包外零生产调用方** ——
    `collect_host_timeline` / `ir_from_timeline` 的命中全部落在自身包内
    （`forensics/__init__.py` 的转发 + 自身定义/文档 + **本测试文件**）⇒
    采集器是"孤岛"：能力写好了，但生产链路上永远不跑（测试全绿也没用）。
    本用例把"报告相位必须调用它"钉死，防止再退回孤岛。

    口径（AST，不看文本）：只认**真的调用**，注释/docstring 里提到不算 ——
    本文件已有一条"把文档当代码"的翻车记录（见上面那条用例的 docstring）。
    """
    import ast
    from pathlib import Path

    from vulnclaw.ai.orchestration.phases import phases_report as pr

    src = Path(pr.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        name = fn.id if isinstance(fn, ast.Name) else (
            fn.attr if isinstance(fn, ast.Attribute) else "")
        if name in ("collect_host_timeline", "collect_host_forensics_for_report"):
            calls.append(f"{name}@{node.lineno}")

    assert calls, (
        "报告相位没有真的调用主机取证采集器 ⇒ 模块又变回孤岛"
        "（包外零生产调用方，能力永远不生效）"
    )
    assert any(c.startswith("collect_host_timeline") for c in calls), (
        f"报告相位没有直接引用 collect_host_timeline，命中={calls}"
    )

    # 必须挂在报告相位主入口 `_generate_report` 的**可达路径**上：
    # 只挂在某个从不被调用的辅助函数里，等于没接线。
    report_fn = next(
        (n for n in tree.body
         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
         and n.name == "_generate_report"),
        None,
    )
    assert report_fn is not None, "报告相位主入口 `_generate_report` 不见了"
    called_inside = {
        (n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", ""))
        for n in ast.walk(report_fn) if isinstance(n, ast.Call)
    }
    assert "collect_host_forensics_for_report" in called_inside, (
        "接线函数没有被 `_generate_report` 调用 ⇒ 报告相位不会采集主机时间线"
    )


def test_report_wiring_surfaces_timeline_and_never_swallows(monkeypatch):
    """运行时：报告相位取时间线 —— OK 原样带上，**SKIPPED 也照实带上原因**。

    不可用/无权限时必须"说出来"而不是静默返空（口径与
    `tests/test_env_selfcheck.py::test_unavailable_capability_never_returns_silently`
    一致；这里把"报告相位这一层会不会吞掉原因"也钉死）。
    """
    import asyncio
    from types import SimpleNamespace

    from vulnclaw.ai.orchestration.phases import phases_report as pr
    from vulnclaw.modules.forensics import host_collector as hc

    seen_sessions: list = []

    async def _skip(session_id, **_kw):
        seen_sessions.append(session_id)
        return {
            "version": hc.TIMELINE_VERSION, "scan_session_id": session_id,
            "platform": "windows", "status": "SKIPPED",
            "reason": "需要管理员权限读取 Security 日志（当前权限不足）",
            "counts": {"events": 0}, "events": [],
        }

    # 打桩打在 host_collector 模块属性上：接线函数是**调用期** from-import，
    # 因此替换能生效（若改成模块顶层 import，这条会红 —— 那正是我们要的灵敏度）。
    monkeypatch.setattr(hc, "collect_host_timeline", _skip)

    orch = SimpleNamespace(target="http://t.example.com", _start_time=1750000000.0)
    timeline = asyncio.run(pr.collect_host_forensics_for_report(orch))

    assert seen_sessions == ["http://t.example.com@1750000000"], (
        f"报告相位没有用扫描会话标识调用采集器，实际={seen_sessions}"
    )
    assert timeline.get("status") == "SKIPPED", timeline
    assert "权限" in str(timeline.get("reason") or ""), (
        f"不可用原因被接线层吞掉了（复核方看不出为什么没采到）: {timeline}"
    )
    assert timeline.get("events") == [], "无权限时不得产出任何（伪造的）事件"
