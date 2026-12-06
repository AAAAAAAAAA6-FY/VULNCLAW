"""危险操作权限门卫（Danger Guard）单元测试。

验证三类行为：
  1. deny（默认）：危险操作一律拒绝；非危险操作恒放行；
  2. allow：显式放行后危险操作通过；
  3. 审计：每次决策都进入审计环，可查询。
"""
import pytest

from vulnclaw.core.danger_guard import (
    DANGEROUS_OPS,
    TOOL_DANGER_PROFILES,
    DangerGuard,
    tool_danger_level,
    tool_danger_op,
)


@pytest.fixture
def guard(monkeypatch):
    monkeypatch.setattr("vulnclaw.core.danger_guard.settings.dangerous_mode", "deny")
    monkeypatch.setattr("vulnclaw.core.danger_guard.settings.dangerous_allow_list", [])
    g = DangerGuard()
    # ⚠️ 必须先退出**合规模式**（2026-09-30 修）：`require_approval` 在合规模式下是
    # "一律拒绝"的**硬上限** —— 即使 mode=allow 或在允许清单里也拒（danger_guard.py:137
    # 注释明写"即使 --dangerous / DANGEROUS_MODE=allow 也不放行"，且 COMPLIANCE_MODE
    # 默认 True）。本组用例测的是 **mode / 允许清单 / 审计** 语义（见文件头 docstring），
    # 故先关掉合规硬上限，否则 allow 类断言恒红。
    # 合规模式自身的行为由 test_platform_security 的合规用例覆盖，不受此处影响。
    g.set_compliance(False)
    return g


def test_deny_mode_blocks_dangerous_ops(guard):
    for op in DANGEROUS_OPS:
        assert guard.require_approval(op, "test") is False, f"{op} 应在 deny 模式下被拒绝"


def test_non_dangerous_op_always_allowed(guard):
    assert guard.require_approval("some_detection_engine", "not dangerous") is True


def test_allow_mode_passes(guard):
    guard.set_mode("allow")
    assert guard.require_approval("msf_exploit", "test") is True


def test_allow_list_selective(guard):
    guard.set_mode("deny")
    guard._allow_list.add("exploit_verify")
    assert guard.require_approval("exploit_verify", "test") is True
    assert guard.require_approval("msf_exploit", "test") is False


def test_prompt_mode_denied_when_non_tty(guard, monkeypatch):
    """非交互环境（CI/后台）下 prompt 模式也自动拒绝，不应阻塞。"""
    guard.set_mode("prompt")
    monkeypatch.setattr("vulnclaw.core.danger_guard.sys.stdin.isatty", lambda: False)
    assert guard.require_approval("exploit_chain", "test") is False


def test_mode_aliases_normalized(guard):
    """兼容 .env 里的布尔写法：false→deny、true→allow；未知值兜底 deny。"""
    assert guard.mode == "deny"
    guard.set_mode("false")
    assert guard.mode == "deny"
    guard.set_mode("true")
    assert guard.mode == "allow"
    assert guard.require_approval("exploit_chain", "test") is True
    guard.set_mode("garbage")
    # 未知写法不生效（保持 allow），避免误配
    assert guard.mode == "allow"


def test_audit_records_decisions(guard):
    guard.require_approval("exploit_chain", "findings=3")
    guard.set_mode("allow")
    guard.require_approval("msf_exploit", "module=x")
    audit = guard.get_audit()
    assert len(audit) == 2
    assert audit[0]["op"] == "exploit_chain"
    assert audit[0]["allowed"] is False
    assert audit[0]["mode"] == "deny"
    assert audit[1]["op"] == "msf_exploit"
    assert audit[1]["allowed"] is True


# ============================================================================
# G-05：工具名 ≠ 危险 op 名 —— 别名表（2026-10-03）
# ============================================================================
# 历史缺陷：`DANGEROUS_OPS` 的键全是**动作名**（msf_exploit / msf_shell_write），
# 而 `require_tool_approval` 收到的是**工具名**（msf / metasploit / shell）。
# 两套命名没有映射表 ⇒ `is_dangerous("msf")` 恒 False ⇒ COMPLIANCE_MODE=ON 下
# 实测 allowed=True（**静默放行**）。下列用例把这条 fail-open 钉死。


@pytest.fixture
def compliance_guard():
    """默认档（COMPLIANCE_MODE=ON）下的门卫 —— 产品契约断言：默认必须开。"""
    from vulnclaw.config.settings import settings as _settings

    assert bool(_settings.compliance_mode) is True, (
        "COMPLIANCE_MODE 默认必须是 ON（settings.compliance_mode）；"
        "若被显式关闭，请改跑 test_tool_wiring_regressions::test_run_tool_respects_compliance_mode"
    )
    g = DangerGuard()
    g.set_mode("deny")          # 只测合规硬上限，不混入 mode 语义
    return g


@pytest.mark.parametrize("tool", [
    "msf", "metasploit", "msfconsole", "msf_payload", "exploit",
    "msf_shell", "meterpreter",
    "sqlmap", "nmap", "curl",
    "shell", "sandbox", "bash", "cmd", "powershell",
])
def test_danger_tool_name_alias_table(compliance_guard, tool):
    """合规模式（默认 ON）下，危险**工具名**必须全部被拒 —— 无论参数里有无越界旗标。

    这是 G-05 的核心断言：修复前这些名字（含实测 allowed=True 的 4 个）全部被放行。
    """
    assert compliance_guard.compliance is True, "COMPLIANCE_MODE 默认应为 ON，否则本组失去意义"
    assert compliance_guard.require_tool_approval(tool, "-u http://127.0.0.1:1/") is False, (
        f"{tool} 在合规模式下必须被拒绝（工具名未映射到危险 op ⇒ 静默放行）"
    )


@pytest.mark.parametrize("tool", [
    "nuclei", "EHole", "katana", "httpx", "subfinder", "nikto", "ffuf",
    "some_detection_engine", "gau",
])
def test_danger_tool_alias_table_negative_control(compliance_guard, tool):
    """负控：只读扫描/引擎名**不得**被别名表误伤（否则默认档扫描能力被打死）。

    ⚠️ 2026-10-15：标本 `waybackurls` 已退役删除（TOOLS_10_GAP.md §4），
    改用**仍在服役**的 `gau`（同能力链的幸存者）—— 负控语义不变：
    只读侦察工具必须恒 `read` 级、不被工具级门禁拦。
    """
    assert compliance_guard.require_tool_approval(tool, "-u http://127.0.0.1:1/") is True, (
        f"{tool} 是只读扫描工具，不该被工具级门禁拦（它的越界参数由 params 黑名单逐条管）"
    )
    assert tool_danger_level(tool) == "read"


def test_alias_table_ops_exist_in_dangerous_ops():
    """别名表引用的每个 op 都必须真实存在于 DANGEROUS_OPS（否则映射等于没接）。"""
    for name, profile in TOOL_DANGER_PROFILES.items():
        assert profile["op"] in DANGEROUS_OPS, f"{name} 指向未登记的 op: {profile['op']}"
        assert profile.get("level") in ("read", "write", "destructive"), name


def test_alias_table_is_case_insensitive():
    """工具名大小写不敏感（ai/tools 里既有 EHole 也有 shell/msfconsole 混写）。"""
    assert tool_danger_op("MSF") == "msf_exploit"
    assert tool_danger_op("MsfConsole") == "msf_exploit"
    assert tool_danger_op("") is None


def test_tier_a_tools_blocked_even_without_compliance(guard):
    """tier A（调起即利用：msf 系 / shell 系）：**关掉合规模式**也必须被拒。

    负控同组：双用途工具（sqlmap/nmap/curl）关掉合规后只按参数黑名单拦，
    只读调用照旧放行 —— 这条界线保证"默认档正常扫描"不会被别名表误伤。
    """
    for tool in ("msf", "metasploit", "msfconsole", "shell", "msf_shell"):
        assert guard.require_tool_approval(tool, "") is False, f"{tool} 属无条件危险工具"
    assert guard.require_tool_approval("sqlmap", "--batch --dbs") is True
    assert guard.require_tool_approval("nmap", "-sV target") is True
    assert guard.require_tool_approval("sqlmap", "--dump") is False
    assert guard.require_tool_approval("nmap", "--script x") is False


def test_dual_use_tool_blocked_under_compliance_but_not_after(guard):
    """双用途工具在合规 ON ⇒ 整工具拒；合规 OFF ⇒ 参数级黑名单仍生效。"""
    assert guard.require_tool_approval("curl", "--upload-file /tmp/x") is False
    assert guard.require_tool_approval("curl", "-sS -i http://127.0.0.1:1/") is True
    g = DangerGuard()
    g.set_compliance(True)
    assert g.require_tool_approval("curl", "-sS -i http://127.0.0.1:1/") is False


def test_audit_records_resolved_danger_op(guard):
    """审计必须记下"因哪个危险动作被拦"（工具名 ≠ op 名，不记就看不出拦的是啥）。"""
    guard.require_tool_approval("msf", "-q")
    last = guard.get_audit()[-1]
    assert last["op"] == "msf"
    assert last["danger_op"] == "msf_exploit"
    assert last["allowed"] is False


# ============================================================
# 治理表 ↔ 画像表 一致性（2026-10-05 新增；铁律10 第一类失效的机械化守卫）
# ============================================================
def test_guarded_declared_tools_are_registered_or_explained():
    """`tool_directory.yaml` 标 `danger: guarded` 的工具，必须在画像表登记**或有书面理由**。

    背景（铁律10 第一类失效）：`core/data/tool_directory.yaml` 里标了
    ``danger: guarded`` 只影响治理清单展示，**真正生效**的是
    ``TOOL_DANGER_PROFILES``；工具名不在该表 ⇒ ``tool_danger_op`` 返回 None ⇒
    COMPLIANCE_MODE=ON 也管不到它（恒放行）。`commix` 当年就是这样静默失守的
    （声明 guarded、已接入产线，但不在画像表内 ⇒ 2026-10-05 补登记）。
    ⚠️ 2026-10-15：`commix` 已**整体退役**（治目声明 + cross_verify 调用点均删除，
    见 _runtime_cache/verify/acc/TOOLS_10_GAP.md §9 —— 它不在
    `core/utils.py::THIRDPARTY_TOOLS` 里，`--download-thirdparty` 永远取不到），
    因此它既不在 guarded 列表、也不在本豁免表 —— 本用例的**反向断言**（stale）
    会确保"豁免表里的名字已消失"被发现，这正是那次静默失守留下的机械防线。

    本守卫不要求"全部登记"——**纯只读工具登记即默认被拒**（登记反而误伤正常扫描），
    因此改为要求"要么登记、要么在 `_GUARDED_NOT_REGISTERED` 里写明为什么"。

    审计结论（2026-10-05，逐个查生产调用点参数后得出，勿凭印象改）：
      · commix —— 有 `--exec/--exec-cmd` ⇒ 当年已登记（本轮退役，画像同步移除）
      · nuclei —— 有 `-w` 攻击链 / `-code`，但项目负控把它定为只读工具，
        登记会在默认档打死主力扫描器 ⇒ **有意不登记**，待产品决策
        （证据与最小改法见 danger_guard.py 中该注释）
      · ffuf / naabu / rustscan / codeql / amass —— 逐个核实为纯只读或零调用点
    """
    import pathlib

    import yaml

    from vulnclaw.core.danger_guard import TOOL_DANGER_PROFILES

    # 有意不登记的 guarded 工具 + 理由（新增工具必须在此登记理由，否则本守卫变红）
    _GUARDED_NOT_REGISTERED = {
        "nuclei": "有 -w 攻击链/-code 副作用面，但项目负控 test_danger_tool_alias_table_"
                  "negative_control 定其为只读工具；登记会在默认档打死主力扫描器 ⇒ 待产品决策",
        "ffuf": "产线路径 directory_ffuf.py:173 仅 GET（无 -X）；只读目录爆破",
        "naabu": "ai/tools.py:325 仅注册、recon.py:1029 调度侧显式排除；纯端口探测",
        "rustscan": "recon.py:920-929 仅 -a/-p/-b/-g（-g 是 grepable，非 --scripts）；纯端口探测",
        "codeql": "codeql_adapter.py 走 create_subprocess_exec 纯本地静态分析，不经 run_tool",
        "amass": "全仓零生产调用点（仅治理声明），subdomain_enum 链实际用 subfinder。"
                 "注（2026-10-14 实测）：`amass enum` **默认即被动**（-h 明写 -passive "
                 "\"Deprecated since passive is the default setting\"），主动行为需显式 "
                 "-active/-brute；故其 guarded 画像来自「具备主动能力」而非「默认会主动打」。"
                 "接线前还须解决本机不可跑（%APPDATA%\\amass 不可写 ⇒ 输出 0 主机名），"
                 "详见 tool_directory.yaml 的 amass 条目。",
        "ysoserial_net": "dotnet_deserialization 引擎按治理登记只生成载荷不发送（v1.36 三件套补位，2026-11-24）；发送动作本身走 run_tool 参数审批面。画像登记属 TODO，本条为过渡性豁免——TOOL_DANGER_PROFILES 登记后应删除。",
    }

    d = yaml.safe_load(
        (pathlib.Path(__file__).resolve().parents[1]
         / "src/vulnclaw/core/data/tool_directory.yaml").read_text(encoding="utf-8"))
    tools = d.get("tools", d) or {}
    guarded = {k for k, v in tools.items()
               if isinstance(v, dict) and v.get("danger") == "guarded"}

    # 防退化：yaml 解析口径变了就静默通过
    # ⚠️ 2026-10-15：`guarded` 集合当前为 {nuclei, ffuf, sqlmap, nmap, naabu, rustscan,
    #   fscan, amass, codeql} —— commix 退役后仍 ≥ 5（删除它不影响本防退化下限）。
    assert len(guarded) >= 5, f"guarded 工具数异常偏少（{len(guarded)}），yaml 口径可能变了: {sorted(guarded)}"

    unregistered = sorted(guarded - set(TOOL_DANGER_PROFILES))
    unexplained = sorted(set(unregistered) - set(_GUARDED_NOT_REGISTERED))
    assert not unexplained, (
        "guarded 工具既未登记进 TOOL_DANGER_PROFILES、也没写明不登记的理由: %s "
        "—— 有副作用面的必须登记（否则 COMPLIANCE_MODE 管不到）；纯只读的请在 "
        "_GUARDED_NOT_REGISTERED 里写明理由" % unexplained)

    # 反向：登记豁免表里的名字若已不存在，会掩盖 yaml 口径变化
    stale = sorted(set(_GUARDED_NOT_REGISTERED) - guarded)
    assert not stale, (
        f"不登记豁免表里的工具已不在 yaml guarded 列表中（口径变了）: {stale}")
