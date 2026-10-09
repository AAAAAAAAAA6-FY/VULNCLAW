"""fscan 融合（thirdparty/fscan.exe）的常驻守卫测试。

## 为什么需要这个文件（背景，别删）
`thirdparty/fscan.exe`（8.5 MB，ver 2.2.0）此前**全项目零引用**：磁盘上有、可执行、
`tool_available("fscan")` 返回 True，但 `core/data/tool_directory.yaml` 没声明它、
`core/danger_guard.py` 没登记它、`modules/recon.py` 没有调用点
⇒ 一份躺在 git 里的开源成品被白白闲置（用户 2026-10-09 明确要求
「尽量能够直接使用 git 里面的成品进行扫描器相融合，毕竟全部自己写太浪费 token」）。

本文件把这次接线**钉住**，覆盖四类断言：
  1. 治理声明齐全（tool_directory.yaml 的 tools + capabilities.candidates）；
  2. 危险画像形状正确（danger_guard 的 dual_use + 攻击旗标黑名单）；
  3. **安全剖面能跑、攻击旗标必拦**（双向，缺一即为假集成）；
  4. 输出解析对得上 fscan 的真实两种输出形状，且**不把 closed 端口当开放端口**。

## 设计要点：为什么用 AST 而不是硬编码参数副本
若本文件里手抄一份「安全剖面」参数列表，`recon.py` 改了参数而测试没跟着改时
测试仍然全绿 —— 那就是**假绿**（本项目反复打击的形态）。
故 `_fscan_args_template()` 直接从 `PortScanner._scan_with_fscan` 的源码里
AST 取出 `run_tool(..., args=[...])` 的**真实字面量列表**，
被断言的永远是实现里真正会传下去的那串参数。
"""
import ast
import inspect
import json
import re
import textwrap
from pathlib import Path

import pytest
import yaml

from vulnclaw.core.danger_guard import (
    resolve_tool_danger_profile,
    tool_danger_level,
    tool_dual_use,
)
from vulnclaw.modules.recon import PortScanner

_REPO = Path(__file__).resolve().parents[1]
_TOOL_DIRECTORY = _REPO / "src" / "vulnclaw" / "core" / "data" / "tool_directory.yaml"

#: fscan 的影响性旗标 —— 出现任何一个都意味着"只读发现"这个前提不成立。
#: 与 `danger_guard.py` 的 `TOOL_DANGER_PROFILES["fscan"]["params"]` 必须一致（下方有断言）。
_ATTACK_FLAGS = (
    "-rwf", "-rwc", "-rwp", "-rs", "-rf",              # Redis 利用
    "-rsh",                                            # 反弹 shell
    "-sc",                                             # shellcode
    "-win-pe", "-persistence-file",                    # 写 PE / 持久化
    "-keylog-output", "-local",                        # 键盘记录
    "-fsh-port", "-start-socks5",                      # 正向 shell / SOCKS5
    "-download-url", "-download-path",                 # 载荷投放
    "-hash",                                           # pass-the-hash
    "-user", "-pwd", "-upf", "-sshkey",                # 口令爆破输入
    "-full", "-pocname", "-pocpath",                   # POC 利用
    "-dns",                                            # DNS 外带
)

#: 只读剖面必须显式带上的"关闭"开关。少任何一个，fscan 的默认行为都会带上
#: 爆破/POC/Redis 利用 —— 那是**真实副作用**，不是"扫得更全"。
_REQUIRED_SAFE_FLAGS = ("-nobr", "-nopoc", "-noredis", "-np")


def _fscan_args_template():
    """从 `_scan_with_fscan` 源码里 AST 取出真实的 `args=[...]` 字面量列表。

    返回 `(位置参数列表, 是否含 **展开)`；展开若出现则本测试直接失败，
    因为那意味着参数不再是静态可审计的（黑名单就无法保证覆盖）。
    """
    src = inspect.getsource(PortScanner._scan_with_fscan)
    # inspect.getsource 对**方法**返回的是带类体缩进的源码，必须先 dedent 才能 parse
    tree = ast.parse(textwrap.dedent(src))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        fname = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if fname != "run_tool":
            continue
        for kw in node.keywords:
            if kw.arg != "args":
                continue
            assert isinstance(kw.value, ast.List), (
                "fscan 的 args 必须是**静态列表字面量**，否则参数黑名单无法审计"
            )
            out = []
            for elt in kw.value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    out.append(elt.value)
                elif isinstance(elt, ast.Starred):
                    pytest.fail("fscan 的 args 不得使用 *展开 —— 参数将无法静态审计")
                else:
                    # 如 str(self.ports) / tmp_hosts 等运行期取值，占位即可
                    out.append("<dynamic>")
            return out
    pytest.fail("在 _scan_with_fscan 中找不到 run_tool(..., args=[...]) 调用")


# ---------------------------------------------------------------- 治理声明
def test_fscan_declared_in_tool_directory():
    """fscan 必须在治理唯一权威里声明，否则能力链永远看不到它。"""
    data = yaml.safe_load(_TOOL_DIRECTORY.read_bytes().decode("utf-8"))
    tools = data.get("tools") or {}
    assert "fscan" in tools, "fscan 未在 tool_directory.yaml 的 tools 段声明"
    entry = tools["fscan"]
    assert entry.get("capability") == "port_scan"
    assert entry.get("danger") == "guarded", "fscan 是双用途工具，必须标 guarded"
    assert entry.get("ver"), "必须记录实测版本（fscan.exe -help 自报 2.2.0）"


def test_fscan_in_port_scan_capability_chain():
    """fscan 必须在 port_scan 的候选链里，否则 _port_scan_order() 永不返回它。"""
    data = yaml.safe_load(_TOOL_DIRECTORY.read_bytes().decode("utf-8"))
    cands = ((data.get("capabilities") or {}).get("port_scan") or {}).get("candidates") or []
    assert "fscan" in cands, f"fscan 不在 port_scan 候选链里：{cands}"


# ---------------------------------------------------------------- 危险画像
def test_fscan_registered_in_danger_guard():
    prof = resolve_tool_danger_profile("fscan")
    assert prof, "fscan 未在 TOOL_DANGER_PROFILES 登记 ⇒ 合规模式管不到它（fail-open）"
    assert prof.get("op") == "exploit_verify"
    assert tool_dual_use("fscan") is True, "fscan 是双用途，必须 dual_use"


def test_fscan_level_is_read_not_write():
    """level 必须是 read。

    这是**语义要求**，不是风格偏好：`tool_registry.py:923` 的判据是
    「read 级工具仅当参数命中黑名单时才查本表」。定成 write/destructive 会让
    `is_danger_allowed()` 在 deny 档把整个工具拦掉 ⇒ fscan 永远跑不起来（假集成）。
    """
    assert tool_danger_level("fscan") == "read"


def test_fscan_blacklist_covers_every_attack_flag():
    """画像里的黑名单必须覆盖全部攻击旗标（少一个就是一条真实副作用通道）。"""
    params = tuple(resolve_tool_danger_profile("fscan").get("params") or ())
    missing = [f for f in _ATTACK_FLAGS if f not in params]
    assert not missing, f"下列攻击旗标未进黑名单：{missing}"


# ---------------------------------------------------------------- 双向闸门
def test_fscan_safe_profile_not_blocked(tmp_path):
    """安全剖面**不得**命中任何黑名单子串（否则默认档直接拦截 = 再次假集成）。

    ⚠️ 特别构造：参数文本里含 TMP_DIR 绝对路径（真实运行时会含
    `C:\\Users\\<name>\\AppData\\Local\\Temp\\...`），用来证明 `-user` / `-local`
    这类黑名单**不会**因为路径里的 `\\Users` / `\\Local` 而误命中
    （闸门按子串匹配，子串要求连字符紧邻）。
    """
    args = _fscan_args_template()
    host_file = str(tmp_path / "fscan_ab12cd34.txt")
    out_file = str(tmp_path / "fscan_ab12cd34.json")
    rendered = " ".join(
        host_file if a == "-hf" else (out_file if a == "-o" else a) for a in args
    )
    # 补上真实路径前缀形状（含 \Users / \Local），复刻生产环境最容易误命中的情形
    rendered += f" C:\\Users\\someuser\\AppData\\Local\\Temp\\x\\{out_file}"
    params = tuple(resolve_tool_danger_profile("fscan").get("params") or ())
    hits = [p for p in params if p in rendered]
    assert not hits, f"安全剖面被黑名单误命中：{hits}\n实际参数文本：{rendered}"


def test_fscan_required_safe_flags_present():
    """四个关闭开关必须在实现里**真的出现**（不是只在注释里）。"""
    args = _fscan_args_template()
    missing = [f for f in _REQUIRED_SAFE_FLAGS if f not in args]
    assert not missing, (
        f"_scan_with_fscan 缺少关闭开关 {missing} ⇒ fscan 会带爆破/POC/Redis 利用运行"
    )


def _run_tool_would_consult_guard(name: str, args_text: str) -> bool:
    """复刻 `tool_registry.py:888-935` 的**真实**执行前判据。

    这一步不能省、也不能用 `require_tool_approval` 的返回值代替 —— 两者语义不同，
    混淆会得出与生产相反的结论（本文件的第一次实现就栽在这里，留作教训）：

      · `run_tool`（**唯一**真实执行路径）对 **read 级**工具，`_needs_approval` 初值为
        False，**只有当参数命中黑名单**时才置 True 去查 DangerGuard；
      · 而直接调 `require_tool_approval(name, args)` 时，`dual_use` 工具在
        COMPLIANCE_MODE=ON 下会**无条件**返回 False（danger_guard.py:362 的合取式
        最后一项是 `not self._compliance`）。

    ⇒ 对 nmap/fscan 这类 "read + dual_use + params" 的画像，
    **"能不能跑"由参数决定，不由 compliance 决定**；直接问 `require_tool_approval`
    会得到"恒不可跑"的错误印象。这里显式复刻判据，让测试与生产同构。
    """
    from vulnclaw.core.danger_guard import resolve_tool_danger_profile
    from vulnclaw.core.tool_registry import grade_danger_op, is_danger_allowed

    op_level = grade_danger_op(name)
    if not is_danger_allowed(op_level):      # G5 分级门（read 恒放行）
        return True
    if op_level != "read":
        return True
    prof = resolve_tool_danger_profile(name) or {}
    return any(p and p in args_text for p in (prof.get("params") or ()))


def test_fscan_read_level_survives_the_g5_gate():
    """**假集成防线**：level 必须是 read，否则 fscan 在 deny 档永远跑不起来。

    `tool_registry.py:891 is_danger_allowed("write")` 在默认档是 False ⇒
    整个工具被拦，端口/服务识别能力等于没接。这条断言的价值在于：
    若有人把 level 从 read 改成 write（看起来"更安全"），本测试立刻变红。
    """
    from vulnclaw.core.tool_registry import grade_danger_op, is_danger_allowed

    assert grade_danger_op("fscan") == "read"
    assert is_danger_allowed("read") is True, "read 级必须恒放行，否则 fscan 无法调度"


def test_fscan_safe_profile_never_consults_guard():
    """安全剖面**不得**触发危险审批 ⇒ 任何 compliance 档位下都能真跑。

    这是"能跑"这一侧的核心断言，与下面的"必拦"合起来才是双向验证。
    """
    args = _fscan_args_template()
    rendered = " ".join(a for a in args if a != "<dynamic>")
    assert _run_tool_would_consult_guard("fscan", rendered) is False, (
        "安全剖面触发了危险审批 ⇒ fscan 在默认档会被拦死（假集成）"
    )


def test_fscan_attack_flags_blocked_by_guard(monkeypatch):
    """每个攻击旗标拼进真实安全剖面后都必须**既触发审批、又被拒绝**。"""
    from vulnclaw.core.danger_guard import DangerGuard

    monkeypatch.setattr("vulnclaw.core.danger_guard.settings.dangerous_mode", "deny")
    monkeypatch.setattr("vulnclaw.core.danger_guard.settings.compliance_mode", True)
    g = DangerGuard()
    assert g.compliance is True, "默认档（COMPLIANCE_MODE 开）正是本用例要覆盖的档位"

    args = [a for a in _fscan_args_template() if a != "<dynamic>"]
    base = " ".join(args) + " 127.0.0.1"
    for flag in _ATTACK_FLAGS:
        text = f"{base} {flag} x"
        assert _run_tool_would_consult_guard("fscan", text) is True, (
            f"攻击旗标 {flag} 未触发审批（黑名单漏了它）"
        )
        assert g.require_tool_approval("fscan", text) is False, (
            f"攻击旗标 {flag} 触发了审批但被放行"
        )


def test_fscan_safe_invocation_has_no_attack_flag_literals():
    """源码级断言：`_scan_with_fscan` 的源码里不得出现任何攻击旗标字面量。

    与 `test_fscan_required_safe_flags_present` 互补 —— 那条查"该有的有没有"，
    这条查"不该有的有没有"（防止有人后续顺手加个 `-full`）。
    """
    src = inspect.getsource(PortScanner._scan_with_fscan)
    # docstring 里会**列举**攻击旗标（用于说明为何禁止），故只检查代码部分
    body = re.sub(r'""".*?"""', "", src, flags=re.S)
    found = [f for f in _ATTACK_FLAGS if re.search(re.escape(f) + r"\b", body)]
    assert not found, f"_scan_with_fscan 代码里出现攻击旗标：{found}"


# ---------------------------------------------------------------- 输出解析
def test_fscan_registered_as_port_backend():
    """必须在 `_PORT_BACKENDS` 里 —— 治理候选到此列才允许真正调度。"""
    assert "fscan" in PortScanner._PORT_BACKENDS


@pytest.mark.asyncio
async def test_fscan_dispatch_is_wired(monkeypatch):
    """`_scan_with("fscan", …)` 必须真的路由到 fscan 实现（降级链靠它）。

    ⚠️ 本用例是**变异实测发现的覆盖缺口**补上来的：把 `_scan_with` 里的
    `if name == "fscan":` 分支整段删掉时，其余 21 个用例**全部照绿** ——
    因为没有任何用例走过这条分派。而 `_port_scan_order()` 返回的名字最终
    就是交给 `_scan_with` 执行的，分派断了等于 fscan 有声明、有解析器、
    却永远跑不到（典型"声明≠接线"）。
    """
    scanner = PortScanner()
    called = {}

    async def fake_fscan(hosts):
        called["hosts"] = list(hosts)
        return {9999}

    # 实例属性赋值不做描述符绑定 ⇒ fake_fscan 收到的就是 hosts，不会多一个 self
    monkeypatch.setattr(scanner, "_scan_with_fscan", fake_fscan)
    got = await scanner._scan_with("fscan", ["10.0.0.7"])
    assert got == {9999}, "_scan_with('fscan', …) 未路由到 _scan_with_fscan"
    assert called.get("hosts") == ["10.0.0.7"]


def test_fscan_parser_reads_stdout_jsonl(tmp_path):
    stdout = "\n".join([
        '{"type":"PORT","target":"10.0.0.1","status":"open","host":"10.0.0.1","port":445}',
        '{"type":"PORT","target":"10.0.0.1","status":"open","host":"10.0.0.1","port":3389}',
        '{"type":"SERVICE","target":"10.0.0.1:445","status":"identified","host":"10.0.0.1",'
        '"port":445,"service":"microsoft-ds","product":"Microsoft Windows SMB2","os":"Windows"}',
    ])
    recs = PortScanner._fscan_records(stdout, str(tmp_path / "missing.json"))
    kinds = [r.get("type") for r in recs]
    assert kinds == ["PORT", "PORT", "SERVICE"]
    ports = {int(r["port"]) for r in recs if r.get("type") == "PORT"}
    assert ports == {445, 3389}


def test_fscan_parser_reads_out_file_and_flattens_details(tmp_path):
    """`-o` 落盘 JSON 的有用字段在 `details` 里，必须摊平后才与 stdout 那路同形。"""
    blob = {
        "scan_time": "x",
        "summary": {"total_hosts": 1, "total_ports": 1, "total_services": 1, "total_vulns": 0},
        "ports": [{"time": "t", "type": "Port", "target": "10.0.0.2", "status": "open",
                   "details": {"host": "10.0.0.2", "port": 6379}}],
        "services": [{"time": "t", "type": "Service", "target": "10.0.0.2:6379",
                      "status": "identified",
                      "details": {"host": "10.0.0.2", "port": 6379, "service": "redis",
                                  "banner": "Redis", "product": "Redis"}}],
    }
    f = tmp_path / "out.json"
    f.write_bytes(json.dumps(blob).encode("utf-8"))
    recs = PortScanner._fscan_records("", str(f))
    ports = [r for r in recs if str(r.get("type", "")).upper() == "PORT"]
    svcs = [r for r in recs if str(r.get("type", "")).upper() == "SERVICE"]
    assert len(ports) == 1 and int(ports[0]["port"]) == 6379
    assert len(svcs) == 1
    assert svcs[0]["service"] == "redis" and svcs[0]["product"] == "Redis"


def test_fscan_parser_tolerates_garbage_lines(tmp_path):
    """单行坏数据不得中断整个解析（T15 容错纪律）。"""
    stdout = "not json\n{\"type\":\"PORT\",\"status\":\"open\",\"port\":80}\n{bad json\n\n"
    recs = PortScanner._fscan_records(stdout, str(tmp_path / "nope.json"))
    assert [r.get("type") for r in recs] == ["PORT"]


def test_fscan_parser_ignores_corrupt_out_file(tmp_path):
    """落盘文件损坏时不得抛异常（真实场景：进程被 kill，JSON 写了一半）。"""
    f = tmp_path / "half.json"
    f.write_bytes(b'{"summary": {"total_hosts": 1')
    assert PortScanner._fscan_records("", str(f)) == []


@pytest.mark.asyncio
async def test_fscan_scan_rejects_non_open_ports(monkeypatch):
    """**关键**：只采信 status == "open"。

    与 nmap 解析那次的坑同型（docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md：
    grepable 输出里 `80/closed/tcp//http///` 被当成开放端口）。fscan 的 PORT 记录
    同样带 status 字段，不看就会把 closed/filtered 当开放端口，后续还会对并不存在的
    端口做服务探测。
    """
    scanner = PortScanner()
    monkeypatch.setattr(
        "vulnclaw.modules.recon.tool_available", lambda _n: True,
    )

    async def fake_run_tool(name, args=None, timeout=None):
        return {
            "returncode": 0,
            "stdout": "\n".join([
                '{"type":"PORT","status":"open","host":"10.0.0.3","port":80}',
                '{"type":"PORT","status":"closed","host":"10.0.0.3","port":81}',
                '{"type":"PORT","status":"filtered","host":"10.0.0.3","port":82}',
                '{"type":"PORT","status":"","host":"10.0.0.3","port":83}',
            ]),
        }

    monkeypatch.setattr("vulnclaw.modules.recon.run_tool", fake_run_tool)
    ports = await scanner._scan_with_fscan(["10.0.0.3"])
    assert ports == {80}, f"非 open 状态被误采信：{sorted(ports)}"


@pytest.mark.asyncio
async def test_fscan_dedupes_services_when_both_outputs_present(monkeypatch, tmp_path):
    """stdout 与 -o 两路内容一致 ⇒ 服务指纹不得重复计入。"""
    scanner = PortScanner()
    monkeypatch.setattr("vulnclaw.modules.recon.tool_available", lambda _n: True)
    monkeypatch.setattr("vulnclaw.modules.recon.TMP_DIR", str(tmp_path))

    line = ('{"type":"SERVICE","target":"10.0.0.4:445","status":"identified",'
            '"host":"10.0.0.4","port":445,"service":"smb"}')

    async def fake_run_tool(name, args=None, timeout=None):
        # 复刻 fscan 行为：同时写 -o 文件与 stdout
        out = args[args.index("-o") + 1]
        Path(out).write_bytes(json.dumps({
            "services": [{"type": "Service", "target": "10.0.0.4:445",
                          "status": "identified",
                          "details": {"host": "10.0.0.4", "port": 445, "service": "smb"}}],
        }).encode("utf-8"))
        return {"returncode": 0, "stdout": line}

    monkeypatch.setattr("vulnclaw.modules.recon.run_tool", fake_run_tool)
    await scanner._scan_with_fscan(["10.0.0.4"])
    assert len(scanner.fscan_services) == 1, (
        f"两路输出重复计入：{scanner.fscan_services}"
    )


@pytest.mark.asyncio
async def test_fscan_unavailable_returns_empty_not_fabricated(monkeypatch):
    """工具不可用 ⇒ 空集合 + 空服务列表，**不得编造**任何发现。"""
    scanner = PortScanner()
    monkeypatch.setattr("vulnclaw.modules.recon.tool_available", lambda _n: False)
    assert await scanner._scan_with_fscan(["10.0.0.5"]) == set()
    assert scanner.fscan_services == []


@pytest.mark.asyncio
async def test_fscan_unavailable_never_invokes_run_tool(monkeypatch):
    """M6 变异守卫：`tool_available("fscan")` 为假时必须**根本不尝试执行**。

    为什么要单独断言「没调 run_tool」，而不是像上面那条用例只断言返回值：
    `_scan_with_fscan` 有**两条路径都返回 `set()`** —— ①门禁拦下、②门禁放行但
    工具跑完发现 0 个开放端口（或抛异常被那个宽 `except Exception` 吞掉）。
    **只看返回值区分不了这两者**，所以把 `if not tool_available("fscan")` 整行
    删掉之后，只断言返回值的那条用例照样全绿 —— 这正是变异 M6 实测 SURVIVED 的原因
    （KILLED=13/14，唯一漏网的就是它）。

    ⇒ 教训：**当两条不同路径产生相同返回值时，返回值就不是可观测量**；
    必须去断言副作用（这次调用究竟有没有发生）或日志。副作用是最硬的那个。
    """
    scanner = PortScanner()
    calls = []

    async def spy_run_tool(name, args=None, timeout=None):
        calls.append({"name": name, "args": args, "timeout": timeout})
        # 刻意返回"成功但零发现"，让返回值断言在门禁被删掉时也依然成立 ——
        # 这样只有副作用断言能抓住变异。
        return {"returncode": 0, "stdout": "", "stderr": "", "success": True}

    monkeypatch.setattr("vulnclaw.modules.recon.tool_available", lambda _n: False)
    monkeypatch.setattr("vulnclaw.modules.recon.run_tool", spy_run_tool)

    assert await scanner._scan_with_fscan(["10.0.0.5"]) == set()
    assert scanner.fscan_services == []
    assert calls == [], (
        "工具不可用时仍然尝试执行了 fscan —— "
        "`if not tool_available(\"fscan\"): return set()` 这道门禁被绕过了；"
        f"实际调用 = {calls}"
    )


@pytest.mark.asyncio
async def test_fscan_exception_does_not_break_scan(monkeypatch):
    """单点异常不得中断主流程（T15）。"""
    scanner = PortScanner()
    monkeypatch.setattr("vulnclaw.modules.recon.tool_available", lambda _n: True)

    async def boom(name, args=None, timeout=None):
        raise RuntimeError("boom")

    monkeypatch.setattr("vulnclaw.modules.recon.run_tool", boom)
    assert await scanner._scan_with_fscan(["10.0.0.6"]) == set()
