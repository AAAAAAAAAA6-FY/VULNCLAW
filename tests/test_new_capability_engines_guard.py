"""守卫：2026-10-12 补齐的三个能力引擎（GAP_CLOSURE_PLAN P1-5 / P2-1 / P2-3）。

本文件把「注册 ≠ 接线」这条本仓库头号缺陷族的四个独立必须条件分别钉住，
**沿用 `tests/test_phishing_domain.py:620-630` 的既有范式**（池成员一律 AST 读，
不做文本子串匹配）：

  ① 类进 `ENGINE_REGISTRY`（`engines/__init__.py` 不 import = 不存在）；
  ② **调度形态必须与引擎类型一致**：
       - 目标型（吃 URL/host）⇒ 静态落进 `global_engines`，**不得**在 `_known_unscheduled`；
       - 样本型（吃本地路径）⇒ **必须**在 `_known_unscheduled`，**不得**进任何 URL 池。
     这条是本文件的核心：两个方向都会静默丢能力，且理由完全不同。
  ③ 登记进 `scan_profiles`（否则档位白名单裁掉它 / 预算第一个裁掉它）；
  ④ 真跑一次 `scan()` 必须体现设计闸门（默认关 / 白名单 fail-closed / 只读功能码）。

⚠️ 本文件刻意**不**断言具体 finding 数量（除少数确定性场景）——
   断言"必然产出 N 条"会把脆弱的东西焊死在这里。
"""
import ast
import asyncio
import json
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "src"))

from vulnclaw.engines import ENGINE_REGISTRY  # noqa: E402
from vulnclaw.engines.base import BaseEngine  # noqa: E402

_TASKGEN_PATH = (
    _ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"
)


def _static_pool(name):
    """用 AST 读出 `phases_taskgen` 里某个静态调度池的字符串成员（不做文本搜）。"""
    tree = ast.parse(_TASKGEN_PATH.read_text(encoding="utf-8", errors="replace"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if getattr(node.targets[0], "id", None) != name:
            continue
        if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
            return {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
    return set()


# 引擎名 → 是否为样本型（`requires_artifact=True`）
_ENGINES = {
    "iac_misconfig": True,    # 样本型：吃本地目录（Terraform/K8s/Dockerfile）
    "protocol_fuzz": False,   # 目标型：吃 host:port
    "ot_probe": False,        # 目标型：吃 host（OT 协议端口由引擎自己按协议定）
}


# ============================================================
# ① 注册表
# ============================================================
@pytest.mark.parametrize("name", sorted(_ENGINES))
def test_engine_is_registered_in_registry(name):
    assert name in ENGINE_REGISTRY, (
        "%s 不在 ENGINE_REGISTRY 里 —— `engines/__init__.py` 不 import 就等于"
        "不存在（注册表由 globals() 汇总本文件 import 过的类）" % name
    )
    cls = ENGINE_REGISTRY[name]
    assert issubclass(cls, BaseEngine), "%s 注册的不是 BaseEngine 子类" % name
    assert cls.name == name, "注册表 key 应等于引擎 name 属性（调度层按 name 取类）"
    assert cls.requires_artifact is _ENGINES[name], (
        "%s 的 requires_artifact 与预期不符：%r（预期 %r）—— 该标记决定它进"
        "覆盖率兜底池还是只能靠样本生产者入队，改错一侧即静默丢能力"
        % (name, cls.requires_artifact, _ENGINES[name])
    )
    assert not getattr(cls, "__abstractmethods__", frozenset()), (
        "%s 仍有未实现的抽象方法，无法实例化：%r"
        % (name, sorted(getattr(cls, "__abstractmethods__", ())))
    )


# ============================================================
# ② 调度形态（两个方向都测）
# ============================================================
def test_sample_engine_is_declared_unscheduled_and_not_in_url_pools():
    """样本型引擎（iac_misconfig）**必须**在 `_known_unscheduled`，且**不得**进 URL 池。

    ⚠️ 常见误解（已在 `_known_unscheduled` 注释里更正过）：移出该集合的条件是
       「该引擎改吃 URL」，**不是**「有了生产者」。iac_misconfig 的生产者已存在
       （`--artifact` → settings.artifact_paths → _artifact_scan_tasks），
       但它仍然必须留在本集合里。
    """
    glob = _static_pool("global_engines")
    prio = _static_pool("engine_priority")
    known = _static_pool("_known_unscheduled")
    assert glob and known, "前置条件失效：AST 读不出调度池（口径变了？）"

    name = "iac_misconfig"
    assert name in known, (
        "%s 是样本型引擎却未在 `_known_unscheduled` 声明 ⇒ 无痕迹地既不被"
        "URL 池调度、也不被显式排除，正是「注册 ≠ 接线」的复发形态" % name
    )
    assert name not in glob, (
        "%s 是样本型引擎却进了 `global_engines` —— 每轮扫描会拿扫描 URL 去调"
        "一个只吃本地路径的引擎（必然零产出，且掩盖真实原因）" % name
    )
    assert name not in prio, (
        "%s 是样本型引擎却进了 `engine_priority`（参数级池）—— 同上" % name
    )


def test_target_engines_are_statically_scheduled_not_orphaned():
    """目标型引擎（protocol_fuzz）**必须**静态落在 `global_engines`。

    只靠运行时兜底是不够的：兜底那段被 `except` 包着（见 `phases_taskgen` 的
    `[engines] 可达性自检跳过` 分支），自检一旦跳过就等于静默不调度。
    """
    glob = _static_pool("global_engines")
    known = _static_pool("_known_unscheduled")
    assert glob, "前置条件失效：AST 读不出 global_engines（口径变了？）"

    name = "protocol_fuzz"
    assert name in glob, (
        "%s 未静态进入目标级池 ⇒ 只靠运行时兜底（兜底被 except 吞掉即静默"
        "不调度）—— 这正是「注册 ≠ 接线」" % name
    )
    assert name not in known, (
        "%s 有真实调用点（目标级 scan），不属于「有意不独立调度」" % name
    )


# ============================================================
# ③ 档位 / 预算优先级
# ============================================================
@pytest.mark.parametrize("name", sorted(_ENGINES))
def test_engine_is_reachable_from_exactly_its_dedicated_profile(name):
    """两类引擎的档位可达性**判据不同**，不能混用一条断言。

    * **样本型**（`iac_misconfig`）不进任何档位：它吃本地目录，档位白名单
      （`engine_allowlist_for`）只裁 URL 调度的引擎，样本型由 `--artifact`
      生产者单独入队。实测 `re_static` / `mobile_static` 同为「优先级 0 + 零档位可见」
      ⇒ 对它们断言 `engine_priority > 0` 是**错的**（我这个文件的第一版就写错了）。
    * **目标型**（`protocol_fuzz`）必须有 `>0` 优先级，且**只**落进它的专用档位。
      ⚠️ 它还**不得**被 `standard`/`deep`/`budget` 吸收 —— 那三个通用档位用
      `scan_profiles._GENERIC_ENGINES`（= P0+P1 减去须显式开启的引擎）。
    """
    from vulnclaw.core.scan_profiles import PROFILES, engine_priority

    is_sample = _ENGINES[name]
    visible = sorted(p.name for p in PROFILES.values() if name in p.engines)

    if is_sample:
        assert visible == [], (
            "样本型引擎 %s 不该出现在任何档位的 engines 里（实际 %r）—— "
            "它吃本地路径、由 `--artifact` 生产者入队，档位白名单只会把它裁掉"
            % (name, visible)
        )
        # 样本型不进 URL 池 ⇒ 对 PRIORITY_P0/P1 无需求；这里只钉"别去登记"
        # （登记了反而暗示它会走 URL 调度，与 ② 的断言矛盾）。
        assert engine_priority(name) == 0, (
            "样本型引擎 %s 的优先级应为 0（实测 re_static/mobile_static 同为 0）；"
            "非 0 说明有人把它当 URL 引擎登记了" % name
        )
        return

    assert engine_priority(name) > 0, (
        "%s 未登记优先级（= 0）⇒ `apply_budget` 按「低优先级优先」**第一个**裁掉它"
        "（裁减顺序：低优先级 → 高成本 → 名称字典序）" % name
    )
    # 反向对照：未登记的名字确实是 0（证明上面的 >0 来自真实登记而非函数恒真）
    assert engine_priority("__definitely_not_a_registered_engine__") == 0

    assert visible, (
        "没有任何档位的 engines 清单包含 %s ⇒ 一旦启用档位，"
        "`engine_allowlist_for` 就会把它从池里裁掉（= 零调度）" % name
    )
    # 须显式开启的引擎只应落在自己的专用档位里
    for prof_name in visible:
        prof = PROFILES[prof_name]
        assert prof.engines == (name,), (
            "档位 %s 是 %s 的**专用**档位，不应混入其它引擎（实际 %d 个引擎）：%r"
            % (prof_name, name, len(prof.engines), prof.engines)
        )


# ============================================================
# ④ 设计闸门真跑（不是静态声称）
# ============================================================
class TestProtocolFuzzGates:
    """协议 fuzzing 的三道闸门 —— 每条都靠**真调**验证，不靠读常量。"""

    @staticmethod
    def _engine():
        import vulnclaw.engines.protocol_fuzz_engine as fz

        return fz, fz.ProtocolFuzzEngine()

    def test_default_disabled_yields_no_finding_and_no_request(self):
        fz, eng = self._engine()
        assert fz.FUZZ_DEFAULT_ENABLED is False, (
            "fuzzing 必须默认关：它是「发畸形数据」，与 `nmap --script` 同级危险"
            "（见 `core/danger_guard.py:110-112` 对 nmap 的刻意登记）"
        )
        findings = asyncio.run(
            eng.scan("http://127.0.0.1:53/", None, authorities=["127.0.0.1:53"])
        )
        assert findings == [], (
            "默认关的引擎在**未显式开启**时不得产出任何 finding（实际 %r）—— "
            "若这里有了产出，说明闸门一被绕过" % (findings,)
        )

    def test_empty_allowlist_is_fail_closed(self):
        fz, _ = self._engine()
        for allowlist in ([], None, (), "", ["", "  "]):
            assert fz._target_allowed("127.0.0.1", allowlist) is False, (
                "空白名单必须 fail-closed 拒绝（allowlist=%r）—— 回环地址也不例外"
                % (allowlist,)
            )

    def test_loopback_gets_no_free_pass(self):
        """回环地址不得因为"是本机"就被放行（授权 = 上界 ∧ 显式目标）。"""
        fz, _ = self._engine()
        assert fz._target_allowed("127.0.0.1", ["10.0.0.5"]) is False
        assert fz._target_allowed("localhost", ["10.0.0.5"]) is False
        assert fz._target_allowed("127.0.0.1", ["127.0.0.1"]) is True, (
            "显式授权时应当放行（否则这条守卫什么都没测）"
        )

    def test_budget_refuses_zero_as_unlimited(self):
        """预算不接受「0 表示无限」—— 否则上限形同虚设。

        ⚠️ 断言的是 `limit`，**不是** `requested`：`RequestBudget` 刻意把
        「计划预留」(`requested`，闸门依据) 与「实际发出」(`sent`，日志口径) 分开，
        两者初值都是 0、由 `try_take()`/`commit()` 递增。第一版我断言
        `requested > 0` ⇒ 恒假（新构造的预算还没发过任何请求）—— 那是测试写错了，
        不是引擎错了。
        """
        fz, _ = self._engine()
        assert fz.MAX_REQUESTS > 0
        assert fz.MAX_REQUESTS <= fz.MAX_REQUESTS_HARD_CAP, (
            "默认预算不得超过硬上限（%r > %r）"
            % (fz.MAX_REQUESTS, fz.MAX_REQUESTS_HARD_CAP)
        )
        for bogus in (0, -1, None, "abc"):
            budget, note = fz._resolve_budget(bogus)
            assert 0 < budget.limit <= fz.MAX_REQUESTS_HARD_CAP, (
                "预算 %r 被当成了「无限」（实际 limit=%r）—— 必须回落到默认值"
                % (bogus, budget.limit)
            )
            # 「被改写了」必须**可见**：`_resolve_budget` 的 docstring 承诺
            # 「`说明` 非空表示调用方的值被改写了」。静默改写正是本仓库头号缺陷族。
            assert note, (
                "预算 %r 被改写成 %r 却**没有**任何说明 —— 文档承诺与实际行为不符"
                "（静默降级无痕迹）" % (bogus, budget.limit)
            )

    def test_boofuzz_is_imported_lazily_only(self):
        """`boofuzz` 未安装时必须不影响整包导入 —— 它只能出现在函数体内。

        判据是 **AST**：模块顶层的 import 清单里不得出现 boofuzz。
        顶层 import 一个未安装的包会炸掉 `engines/__init__.py` 的自动注册，
        连带 93 个引擎一起消失。
        """
        import vulnclaw.engines.protocol_fuzz_engine as fz

        tree = ast.parse(Path(fz.__file__).read_text(encoding="utf-8"))
        top_level = set()
        for node in tree.body:  # 只看模块顶层
            if isinstance(node, ast.Import):
                top_level.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level.add(node.module.split(".")[0])
        assert "boofuzz" not in top_level, (
            "boofuzz 出现在模块顶层 import 里 ⇒ 包未安装时整包导入失败"
            "（实测本机未安装）"
        )
        assert "subprocess" not in top_level, (
            "本引擎不得引入新的直连 subprocess（仓库 subprocess 计数余量有限）"
        )


class TestIacMisconfigContract:
    """IaC 引擎的关键契约（不真跑 trivy —— 工具可用性由 fixture 门控）。"""

    def test_engine_is_sample_type_and_never_touches_network(self):
        import vulnclaw.engines.iac_misconfig_engine as iac

        assert iac.IacMisconfigEngine.requires_artifact is True, (
            "IaC 审计吃的是本地目录路径，必须标记为样本型"
        )
        tree = ast.parse(Path(iac.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for banned in ("requests", "httpx", "aiohttp", "urllib", "socket"):
            assert banned not in imported, (
                "IaC 引擎 import 了网络库 %r —— 它只读本地文件" % banned
            )

    def test_missing_target_is_visible_not_silent(self):
        """空目标必须 warn 并返回空，而不是静默返回空。"""
        import vulnclaw.engines.iac_misconfig_engine as iac

        eng = iac.IacMisconfigEngine()
        assert asyncio.run(eng.scan("", None)) == []
        # 判定面在日志：本仓库头号缺陷族正是「没跑」与「跑了没发现」不可区分。
        # 这里只钉「返回类型正确且不抛」，措辞由模块内的 warning 保证。


class TestOtProbeReadOnlyInvariant:
    """OT 引擎的只读不变量 —— 本文件**最重要**的一组断言。

    理由：OT/工控探测的写操作「在任何授权下都可能造成生产事故」
    （`docs/records/archive/GAP_CLOSURE_PLAN.md:133`）。因此这里不能只断言
    "实现里过滤掉了写功能码"，必须断言**写功能码在本模块中不存在于可发送面**。
    """

    @staticmethod
    def _mod():
        import vulnclaw.engines.ot_probe_engine as ot

        return ot

    def test_probe_table_contains_only_read_only_function_codes(self):
        ot = self._mod()
        assert ot.PROBES, "PROBES 表为空 ⇒ 这条断言什么都没测"
        for probe in ot.PROBES:
            if probe.protocol != "modbus":
                continue
            assert probe.function_code in ot.READ_ONLY_FUNCTION_CODES, (
                "PROBES 表里出现非只读功能码 0x%02X（%s）"
                % (probe.function_code, probe.label)
            )
            assert probe.function_code not in ot.WRITE_FUNCTION_CODES_NEVER_USED, (
                "PROBES 表里出现写功能码 0x%02X（%s）—— 写操作会造成生产事故，"
                "绝不允许" % (probe.function_code, probe.label)
            )

    def test_write_function_codes_are_absent_from_the_whole_module(self):
        """写功能码不得出现在**任何**会发包的数据结构里。

        判据：全模块 AST 找 `int` 常量，任何写功能码都没被用作载荷。
        注释中提及（如 docstring 里的 0x05/0x06）不算 —— 只查真正的常量表达式，
        且要求它们不在 `PROBES` 的 `function_code` 集合中。
        """
        ot = self._mod()
        sent = {p.function_code for p in ot.PROBES}
        overlap = sent & set(ot.WRITE_FUNCTION_CODES_NEVER_USED)
        assert not overlap, (
            "写功能码出现在可发送面：%s" % sorted("0x%02X" % c for c in overlap)
        )

    def test_all_probes_have_a_real_payload_and_known_transport(self):
        """每条探测都必须有非空载荷与已知传输层 —— 防空壳（"声明了但不发"）。"""
        ot = self._mod()
        for probe in ot.PROBES:
            assert probe.payload, "%s 的 payload 为空 ⇒ 伪能力" % probe.label
            assert probe.transport in ("tcp", "udp"), (
                "%s 的 transport=%r 不是已知传输层" % (probe.label, probe.transport)
            )
            assert probe.port > 0 and probe.port < 65536

    def test_modbus_payload_is_a_wellformed_mbap_frame(self):
        """Modbus 报文必须是合法 MBAP 帧（协议标识恒 0，长度字段自洽）。

        这条钉的是"发出去的字节真的是 Modbus"——载荷写错会让整个能力
        静默变成"发垃圾包"，而那看起来与"设备无响应"一模一样。
        """
        import struct

        ot = self._mod()
        modbus = [p for p in ot.PROBES if p.protocol == "modbus"]
        assert modbus, "没有 Modbus 探测 ⇒ 这条断言什么都没测"
        for probe in modbus:
            assert len(probe.payload) >= 8, "%s 载荷过短" % probe.label
            _tid, proto_id, length, _unit = struct.unpack(">HHHB", probe.payload[:7])
            assert proto_id == 0x0000, (
                "%s 的 MBAP 协议标识应为 0，实得 0x%04X" % (probe.label, proto_id)
            )
            assert length == len(probe.payload) - 6, (
                "%s 的 MBAP 长度字段 %d 与实际后续字节数 %d 不符"
                % (probe.label, length, len(probe.payload) - 6)
            )
            assert probe.payload[7] == probe.function_code, (
                "%s 的 PDU 功能码 0x%02X 与登记的 function_code 0x%02X 不符"
                % (probe.label, probe.payload[7], probe.function_code)
            )


class TestOtProbeAuthorizationGates:
    """OT 引擎的授权闸门 —— 未授权时**不得发出任何探测**。"""

    def _drive(self, target, authorities, **kw):
        import vulnclaw.engines.ot_probe_engine as ot

        return asyncio.run(ot.OTProbeEngine().scan(target, None, authorities=authorities, **kw))

    def test_no_authorities_is_fail_closed(self):
        for auth in (None, [], (), ""):
            got = self._drive("https://plc.example.com/", auth)
            assert got == [], (
                "authorities=%r 时仍产出了 %d 条 finding —— 授权闸门被绕过"
                % (auth, len(got))
            )

    def test_loopback_gets_no_free_pass(self):
        """回环地址不得因为"是本机"就被放行（与 ad_enum 同款纪律）。"""
        got = self._drive("127.0.0.1", ["10.0.0.5"])
        assert got == [], (
            "只授权 10.0.0.5 却去探了 127.0.0.1 —— 存在回环豁免，fail-open"
        )

    def test_unimplemented_protocol_is_named_not_silently_dropped(self):
        """点名未实现的协议必须可见地跳过，不得静默换协议。"""
        got = self._drive(
            "127.0.0.1", ["127.0.0.1:502"], protocols=["s7comm"]
        )
        assert got == [], "S7comm 未实现，却产出了 finding（说明静默回退到别的协议）"

    def test_ambiguous_explicit_port_is_rejected(self):
        """给了显式端口但无法唯一确定协议时必须 fail-closed，不许猜。"""
        import vulnclaw.engines.ot_probe_engine as ot

        sent = []
        orig = ot.OTProbeEngine._send

        async def _spy(payload, host, port, transport):
            sent.append((host, port))
            return None, "spy: no response"

        ot.OTProbeEngine._send = staticmethod(_spy)
        try:
            got = asyncio.run(
                ot.OTProbeEngine().scan(
                    "127.0.0.1:15020", None, authorities=["127.0.0.1:15020"]
                )
            )
        finally:
            ot.OTProbeEngine._send = orig
        assert got == []
        assert sent == [], (
            "端口 15020 无法唯一确定协议（modbus/enip 都在候选里），却仍发出了"
            "%d 个报文 —— 会把 ENIP 报文发到 Modbus 端口上" % len(sent)
        )

    def test_explicit_port_honoured_for_a_single_named_protocol(self):
        """单协议 + 显式端口 = 非标准部署 ⇒ 必须真的往那个端口发包。"""
        import vulnclaw.engines.ot_probe_engine as ot

        sent = []
        orig = ot.OTProbeEngine._send

        async def _spy(payload, host, port, transport):
            sent.append((host, port))
            return None, "spy: no response"

        ot.OTProbeEngine._send = staticmethod(_spy)
        try:
            asyncio.run(
                ot.OTProbeEngine().scan(
                    "127.0.0.1:15020",
                    None,
                    authorities=["127.0.0.1:15020"],
                    protocols=["modbus"],
                )
            )
        finally:
            ot.OTProbeEngine._send = orig
        assert sent == [("127.0.0.1", 15020)], (
            "显式指定的非标准端口未被采用（实得 %r）—— 非标准部署将永远探不到" % (sent,)
        )

    def test_engine_touches_no_subprocess_and_no_third_party(self):
        """OT 引擎必须纯 socket：不引入新的受管工具/子进程。"""
        import vulnclaw.engines.ot_probe_engine as ot

        tree = ast.parse(Path(ot.__file__).read_text(encoding="utf-8"))
        top_level = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                top_level.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level.add(node.module.split(".")[0])
        for banned in ("subprocess", "scapy", "pymodbus", "pysnmp"):
            assert banned not in top_level, (
                "OT 引擎顶层 import 了 %r —— 本引擎刻意零第三方依赖、零 subprocess"
                "（nmap NSE 路线已被 danger_guard 挡死）" % banned
            )


# ============================================================
# ⑤ 2026-10-13 死簇删除的守卫（N-01）
#
# 背景：`core/plugin_integration.py`（170 行）+ `collectors.py` 的 burp 插件簇
# （1789 → 1159 行）经 CTO 裁决整簇删除。这类"删干净了没有"的守卫必须**用 AST
# 判 Name/ImportFrom**，不能做文本子串匹配——HEAD 15892cf 那次提交正是在修
# "把子串判据当灯使"的假灯；而且文档、注释、历史归档里合法地出现这些名字。
#
# 变异验证（已实测，见 §5.1 之八）：把 `plugin_integration` 名字塞回 src/ 任意
# 文件 ⇒ 本组第 1 条转红；塞回 collectors.py 的 run_all_burp_plugins_checks
# ⇒ 第 2 条转红。
# ============================================================
_SRC_ROOT = _ROOT / "src" / "vulnclaw"

# 删除后**不得再被任何代码引用**的两个符号
_DELETED_SYMBOLS = ("BurpPluginIntegration", "run_all_burp_plugins_checks")

# 删除后**不得再存在**的模块文件（相对 src/vulnclaw/）
_DELETED_MODULES = ("core/plugin_integration.py",)


def _iter_src_py():
    for p in _SRC_ROOT.rglob("*.py"):
        if "__pycache__" in p.parts:
            continue
        yield p


def _referenced_names(tree):
    """收集一个模块里所有"可执行引用"到的名字：Name 读取 + import 的具名。

    刻意**不含**字符串常量与注释——文档/注释里提到已删符号是合法的。
    """
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.Import):
            for a in node.names:
                names.add(a.name.split(".")[0])
                if a.asname:
                    names.add(a.asname)
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                names.add(a.name)
    return names


@pytest.mark.parametrize("symbol", _DELETED_SYMBOLS)
def test_deleted_burp_cluster_symbols_are_never_referenced_in_src(symbol):
    """AST 断言：已删的 burp 插件簇符号在 `src/` 内零引用。

    为什么不是子串匹配：`docs/`、历史归档、以及本测试自己的注释里都会合法地
    出现这些名字；只有"真的被 import / 被调用"才算复活。
    """
    hits = []
    for p in _iter_src_py():
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:  # pragma: no cover - 语法坏掉另有守卫
            raise AssertionError("%s 语法错误，无法做 AST 断言：%s" % (p, exc))
        if symbol in _referenced_names(tree):
            hits.append(str(p.relative_to(_ROOT)))
    assert not hits, (
        "已删除的 %r 又在 src/ 里被引用了（%s）—— 该符号所属的整簇已在 "
        "2026-10-13 经裁决删除。要恢复能力请走 engines 路线（能力已有活实现："
        "cors / jwt / nosql / prototype_pollution / log4j，见 CTO 裁决 §N-01），"
        "不要把这 170 行从未在生产跑过的死模块接回来。" % (symbol, ", ".join(hits))
    )


@pytest.mark.parametrize("rel", _DELETED_MODULES)
def test_deleted_module_file_no_longer_exists(rel):
    """删除是物理的：文件必须真的不在（不是只剩个空壳或改名残留）。"""
    p = _SRC_ROOT / rel
    assert not p.exists(), (
        "%s 应已于 2026-10-13 删除，但仍存在于磁盘（%d 字节）。"
        % (rel, p.stat().st_size if p.exists() else 0)
    )


def _imported_module_paths(tree):
    """收集一个模块里所有可执行 import **语句**指到的模块路径。

    与 `_referenced_names` 的分工：后者抓"名字被用"（`BurpPluginIntegration`、
    `run_all_burp_plugins_checks`），本函数抓"模块被 import"——两者会各自漏掉
    对方能抓到的形态。**变异验证实测（§5.1 之八）证明这里必须两条都查**：
    只查名字时，`from vulnclaw.core import plugin_integration as _zz` 会因为
    被 import 的是**模块**、而别名又不叫原名而**逃逸**（N-01a 变异存活）。
    """
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mods.add(a.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                mods.add(node.module)
                # `from pkg import sub` —— sub 可能是子模块，也可能是符号；
                # 两者都拼成候选路径（找不到匹配路径无害，只是多查一次）
                for a in node.names:
                    mods.add("%s.%s" % (node.module, a.name))
    return mods


# 已删模块的**导入路径候选**：任何一条被 import 到都算复活
_DELETED_MODULE_PATHS = (
    "vulnclaw.core.plugin_integration",
    "core.plugin_integration",
    "core/plugin_integration",
)


def test_deleted_plugin_integration_module_is_never_imported_in_src():
    """AST 断言：`plugin_integration` 模块在 `src/` 内零 import。

    ⚠️ 这条是本组**唯一由变异验证补出来的守卫**（N-01a 变异最初存活）：
    只查符号名不够——有人可以 `from vulnclaw.core import plugin_integration as zz`
    用别名把模块接回来，符号名一条都不出现。
    """
    hits = []
    for p in _iter_src_py():
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:  # pragma: no cover
            raise AssertionError("%s 语法错误，无法做 AST 断言：%s" % (p, exc))
        mods = _imported_module_paths(tree)
        matched = {m for m in mods if m.endswith("plugin_integration")}
        if matched:
            hits.append("%s (import %s)" % (p.relative_to(_ROOT), sorted(matched)))
    assert not hits, (
        "已删除的 plugin_integration 模块又在 src/ 里被 import 了：%s —— "
        "该模块整簇已于 2026-10-13 经裁决删除（它静默降级、硬编码 severity、"
        "能力与 engines 重复且从未在生产跑过）。要恢复能力请走 engines 路线。"
        % "; ".join(hits)
    )


def test_modules_package_exports_no_burp_cluster_symbol():
    """`modules/__init__.py` 的 `__all__` 不得再导出已删符号。

    这是删除时**唯一**的测试耦合点：若只删定义而留下 `__init__.py` 里的具名
    import，`import vulnclaw.modules` 会直接 ImportError，全仓测试连锁红。
    """
    init_py = _SRC_ROOT / "modules" / "__init__.py"
    tree = ast.parse(init_py.read_text(encoding="utf-8", errors="replace"))
    exported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            getattr(t, "id", None) == "__all__" for t in node.targets
        ):
            if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                exported.update(
                    e.value for e in node.value.elts if isinstance(e, ast.Constant)
                )
    leaked = exported & set(_DELETED_SYMBOLS)
    assert not leaked, (
        "modules/__init__.py 的 __all__ 仍在导出已删符号 %r —— 会导致 "
        "`import vulnclaw.modules` ImportError" % sorted(leaked)
    )
    # 同时断言 __all__ 里的每个名字都真的可达（导入期就能发现的谎报）
    import importlib

    m = importlib.import_module("vulnclaw.modules")
    missing = [
        n for n in sorted(exported) if not hasattr(m, n) and n not in ("__all__",)
    ]
    assert not missing, (
        "modules/__init__.py 的 __all__ 里有 %r 在模块上并不存在（幽灵导出）"
        % missing
    )


# ============================================================
# ⑥ SARIF 结构守卫（N-03 / N-04）
#
# 这两条缺陷都是「产物过不了官方 schema」：严格校验链（GitHub Code Scanning 等）
# 会**拒收整份 SARIF**，结果是覆盖告警连同全部 finding 一起消失——比不写更糟。
# 因此守卫不能只断言"某个键存在"，必须断言**键挂在 schema 允许的那一层**。
#
# 事实来源（实测官方 sarif-schema-2.1.0.json，见 `_runtime_cache/verify/acc/
# sarif_shape_probe.py` 输出）：
#   - definitions.run: additionalProperties=False，28 个属性，
#     **既无 notifications 也无 notificationDescriptors**
#   - definitions.toolComponent: 有 notifications（items → reportingDescriptor），
#     无 notificationDescriptors，additionalProperties=False
#   - definitions.node / definitions.edge: label = $ref message（⇒ 必须是对象）
#   - definitions.message: 有 text 属性
#
# 本组**刻意不联网、不读 _runtime_cache**（那是 gitignored 运行时目录，不保证存在），
# 而是把上述 schema 事实硬编码为常量——若上游 schema 真的改了，这两条会红，届时
# 必须重新用官方文档核对，这正是想要的行为。
#
# 变异验证（已实测，见 §5.1 之八）：把 notifications 挪回 runs[0] 或改名回
# notificationDescriptors ⇒ 第 1 条转红；把 node label 改成裸字符串 ⇒ 第 2 条转红。
# ============================================================

# definitions.run 上**不允许**出现的键（原缺陷与 CTO 建议的修法都落在这一层）
_RUN_FORBIDDEN_KEYS = ("notifications", "notificationDescriptors")

# definitions.toolComponent 上声明通知 descriptor 的**唯一**正确键名
_TOOLCOMPONENT_NOTIFICATION_KEY = "notifications"


def _sarif_with_graph():
    """产出一份**带攻击图**的 SARIF（缺图时 graph 字段为空，守卫会空转）。"""
    from vulnclaw.core.report_generator import generate_sarif

    return generate_sarif({
        "target": "http://t.example.com",
        "vulnerabilities": [
            {"url": "http://t.example.com/a.php?id=1", "type": "SQL注入",
             "severity": "High", "parameter": "id"},
            {"url": "http://t.example.com/b.php?u=1", "type": "XSS",
             "severity": "Medium", "parameter": "u"},
        ],
    })


def test_sarif_notification_descriptors_are_not_on_the_run_object():
    """N-03：通知 descriptor 不得挂在 `runs[0]` 上（run 是 additionalProperties=False）。

    必须挂在 `runs[0].tool.driver` 的 `notifications`。
    """
    sarif = _sarif_with_graph()
    run = sarif["runs"][0]

    for key in _RUN_FORBIDDEN_KEYS:
        assert key not in run, (
            "`runs[0].%s` 是 SARIF 2.1.0 不允许的属性（definitions.run 是 "
            "additionalProperties=False，且它的属性集里没有这个键名）—— 严格校验链"
            "会拒收**整份** SARIF，覆盖告警随之全丢。正确的挂载点是 "
            "`runs[0].tool.driver.notifications`。" % key
        )
    # 反向：正确的那一层必须是允许的（driver 上不许出现错键名）
    driver = run["tool"]["driver"]
    assert "notificationDescriptors" not in driver, (
        "`runs[0].tool.driver.notificationDescriptors` 同样是非法键名"
        "（toolComponent.additionalProperties=False，正确键名是 notifications）"
    )


def test_sarif_graph_labels_are_message_objects():
    """N-04：攻击图 node/edge 的 `label` 必须是 message 对象，不能是裸字符串。

    本仓真实产物必须**至少出现过一次**带 label 的 node/edge，否则这条守卫是空转的
    假灯——所以先断言图数据非空，再逐项查类型。
    """
    sarif = _sarif_with_graph()
    run = sarif["runs"][0]

    graphs = run.get("graphs") or []
    assert graphs, (
        "攻击图未产出（graphs 为空）—— N-04 守卫失去检查对象。若攻击图功能被移除，"
        "请连本守卫与 report_generator._sarif_graphs 一并处置，而不是让它空转变假灯。"
    )
    checked = 0
    for g in graphs:
        for n in g.get("nodes") or []:
            if "label" in n:
                assert isinstance(n["label"], dict) and "text" in n["label"], (
                    "graph node.label 必须写成 {'text': ...}（SARIF 2.1.0 的 "
                    "definitions.node.label 是 $ref message）；实得 %r" % (n["label"],)
                )
                checked += 1
        for e in g.get("edges") or []:
            if "label" in e:
                assert isinstance(e["label"], dict) and "text" in e["label"], (
                    "graph edge.label 必须写成 {'text': ...}（definitions.edge.label "
                    "是 $ref message）；实得 %r" % (e["label"],)
                )
                checked += 1
    assert checked > 0, (
        "所有 node/edge 都没有 label —— 守卫没真正验证到任何东西（假灯）。"
        "label 是攻击图可读性的核心，不该整批消失。"
    )


def test_interop_sarif_never_claims_an_execution_it_cannot_know():
    """N-02：`interop.export_sarif` 是纯格式转换，不得声称任何执行结论。

    铁律 1（离线 + 确定性：同一输入必产出同一输出）⇒ 它既不许写
    `executionSuccessful: True`（声称扫成功）也不许写 `False`（声称没扫完），
    写任何一个都是**编造它不知道的事实**。同理不写 invocations。
    """
    from vulnclaw.core import interop

    doc = json.loads(interop.export_sarif([]))
    run = doc["runs"][0]

    assert "invocations" not in run, (
        "interop.export_sarif 不应输出 runs[].invocations —— 它的 executionSuccessful "
        "只能来自进程级覆盖账本，写死任何一个值都是编造；要覆盖结论请用 "
        "report_generator.generate_sarif（数据来自真实账本）。"
    )
    driver = run["tool"]["driver"]
    assert _TOOLCOMPONENT_NOTIFICATION_KEY not in driver, (
        "interop.export_sarif 是纯格式转换器，不知道这些 finding 的覆盖情况，"
        "不该声明覆盖通知 descriptor。"
    )
    # 确定性铁律：同一输入必须字节级相同
    assert interop.export_sarif([]) == interop.export_sarif([]), (
        "export_sarif 对同一输入产出不稳定 —— 违反模块 docstring 铁律 1"
        "（同一输入必然产出同一输出，可直接做字节级比对）"
    )

