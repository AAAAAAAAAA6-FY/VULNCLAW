# -*- coding: utf-8 -*-
"""事件驱动能力图守卫：finding 落地 -> 唤醒关联能力（第 3 阶段）。

## 被测对象

- 实现：src/vulnclaw/core/capability_dispatch.py（trigger_finding / match_rules /
  FindingTriggerState / _TRIGGER_RULES / AWAKEN_CAPABILITIES）
- 接线：src/vulnclaw/ai/orchestration/orchestrator.py::_add_finding ->
  _trigger_capabilities_for_finding（**只在真正新增**的分支里）

## 用例分工（与需求逐条对应）

  * TestRuleTableContract —— 规则表契约：每条规则都要有正/负样本、
    引用的能力与引擎必须真实存在、cascade_source 必须与 attack_graph 的级联规则一致。
  * TestRulesPositive —— 每条规则**正向**：给定 finding ⇒ 期望能力被投递。
    参数化覆盖 trigger_rules() 的**全部**规则（新增规则忘写用例会直接红）。
  * TestRulesNegative —— 每条规则**负向**：不匹配的 finding ⇒ 不触发，且
    能力清单**不含**该规则的能力（防止别的规则顺手投了同一能力造成假绿）。
  * TestRealEngineShapes —— **真实引擎产出形态**回归：样本逐字抄自引擎落地处
    （含 SSRF 家族不写 severity 的真实形态）。人造样本统一写了 severity="High"，
    会把"规则读 severity 而真实 finding 没有 severity"这类缺陷假绿掩盖 —— 这一组
    就是为此存在的，两条实测缺陷都由它守卫。
  * TestStormControl —— 去重 / 每轮预算 / 单条上限：同一 finding 落两次只投一次；
    预算耗尽后停止投递并记录（不是静默丢弃）。
  * TestScope —— 越界 URL 一律不投递（复用 url_in_scope 口径）。
  * TestSwitch —— 开关关闭时不投递（默认值另有断言钉住）。
  * TestWiring —— 接线锚点存活（AST）+ 真跑 _add_finding + 判重层先行拦下重复。
  * TestAnchorLiveness —— 元测试：把实现摘掉后正向用例必须变红。
"""
from __future__ import annotations

import ast
import asyncio
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

_ORCH = _ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
_CAP = _ROOT / "src" / "vulnclaw" / "core" / "capability_dispatch.py"


# ==================================================================
# 夹具：把"投递"接到一个列表上（不碰真队列），scope 默认全放行
# ==================================================================
class _Sink:
    def __init__(self) -> None:
        self.tasks = []
        self.priorities = []

    def enqueue(self, task, priority):
        self.tasks.append(task)
        self.priorities.append(priority)

    @property
    def capabilities(self):
        return [t.get("trigger_capability") for t in self.tasks]


def _state(max_tasks: int = 12, max_per_finding: int = 3):
    from vulnclaw.core.capability_dispatch import FindingTriggerState

    return FindingTriggerState(max_tasks=max_tasks, max_per_finding=max_per_finding)


def _run(finding, *, state=None, sink=None, scope=True, sealed=False):
    from vulnclaw.core.capability_dispatch import trigger_finding

    state = state or _state()
    sink = sink or _Sink()
    out = trigger_finding(
        finding, state=state, enqueue=sink.enqueue,
        scope_check=lambda _u: scope,
        is_sealed=lambda: sealed,
    )
    return out, sink, state


# ==================================================================
# 每条规则的正向样本（key 必须与 _TRIGGER_RULES 的 id 一一对应）
# ==================================================================
_POSITIVE = {
    "ssrf_intranet": {
        "type": "SSRF-内网服务发现(redis)",
        "severity": "High",
        "url": "http://t.example/api/fetch?url=x",
        "parameter": "url",
        "evidence": "SSRF 通过 url 访问内网 127.0.0.1:6379，状态 200，Redis 未授权特征",
    },
    "lfi_file_read": {
        "type": "文件包含-LFI(../../etc/passwd)",
        "severity": "High",
        "url": "http://t.example/download?file=a",
        "parameter": "file",
        "evidence": "root:x:0:0:root:/root:/bin/bash",
    },
    "leak_credentials": {
        "type": "敏感信息泄露: aws_key",
        "severity": "High",
        "url": "http://t.example/.env",
        "parameter": "",
        "evidence": "found AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE in response body",
    },
    "sqli_confirmed": {
        "type": "SQL注入-报错型",
        "severity": "Critical",
        "url": "http://t.example/item?id=1",
        "parameter": "id",
        "evidence": "You have an error in your SQL syntax",
    },
    "backup_source_leak": {
        "type": "备份文件泄露: www.zip",
        "severity": "Medium",
        "url": "http://t.example/www.zip",
        "parameter": "",
        "evidence": "备份文件可访问，可能包含源代码 (www.zip, 1.2MB)",
    },
    "upload_artifact": {
        "type": "文件上传-可执行",
        "severity": "High",
        "url": "http://t.example/upload",
        "parameter": "file",
        "evidence": "uploaded shell.php accepted",
    },
    "xss_session": {
        "type": "XSS-反射型",
        "severity": "High",
        "url": "http://t.example/search?q=1",
        "parameter": "q",
        "evidence": "<script>alert(1)</script> reflected",
    },
}


class TestRuleTableContract:
    """规则表 / 能力目录的结构契约（新增规则必须同时满足）。"""

    def test_every_rule_has_a_positive_sample(self):
        """每条规则都要有正向样本 —— 新增规则忘写用例会直接红。"""
        from vulnclaw.core.capability_dispatch import trigger_rules

        ids = {r.id for r in trigger_rules()}
        missing = ids - set(_POSITIVE)
        assert not missing, f"新增规则缺正向样本（请补 _POSITIVE）: {sorted(missing)}"
        extra = set(_POSITIVE) - ids
        assert not extra, f"_POSITIVE 里有已不存在的规则（请删）: {sorted(extra)}"

    def test_at_least_five_real_links(self):
        """需求：至少覆盖 5 条真实链路，且点名的 5 条必须逐条在场。"""
        from vulnclaw.core.capability_dispatch import trigger_rules

        rules = trigger_rules()
        assert len(rules) >= 5, f"规则数 {len(rules)} < 5"
        required = {"ssrf_intranet", "lfi_file_read", "leak_credentials",
                    "sqli_confirmed", "backup_source_leak"}
        assert required <= {r.id for r in rules}, (
            f"需求点名的链路缺失: {sorted(required - {r.id for r in rules})}")

    def test_every_referenced_capability_exists(self):
        """规则引用的能力必须在 AWAKEN_CAPABILITIES 里声明（否则运行时静默跳过）。"""
        from vulnclaw.core.capability_dispatch import (
            awaken_capabilities,
            trigger_rules,
        )

        catalog = awaken_capabilities()
        bad = []
        for rule in trigger_rules():
            for cap in rule.capabilities:
                if cap not in catalog:
                    bad.append(f"{rule.id} -> {cap}")
        assert not bad, f"规则引用了未声明的能力: {bad}"

    def test_every_capability_engine_is_registered(self):
        """能力里的引擎必须真的在 ENGINE_REGISTRY（模块红线 3：不许调度空气）。"""
        from vulnclaw.core.capability_dispatch import awaken_capabilities, engine_exists

        bad = []
        for cap_id, cap in awaken_capabilities().items():
            for eng in cap.engines:
                if not engine_exists(eng):
                    bad.append(f"{cap_id} -> {eng}")
        assert not bad, f"能力引用了未注册的引擎（会得到「执行成功但零结果」）: {bad}"

    def test_every_capability_engine_matches_task_shape(self):
        """引擎形态必须能被执行层消费：engine_bundle 走 check、global_scan 走 scan。"""
        from vulnclaw.core.capability_dispatch import awaken_capabilities

        from vulnclaw.engines import ENGINE_REGISTRY

        bad = []
        for cap_id, cap in awaken_capabilities().items():
            need = "scan" if cap.mode == "target" else "check"
            for eng in cap.engines:
                cls = ENGINE_REGISTRY.get(eng)
                if cls is None or not hasattr(cls, need):
                    bad.append(f"{cap_id} -> {eng}（缺 {need}）")
        assert not bad, f"能力的引擎形态与任务类型不匹配: {bad}"

    def test_cascade_source_exists_in_attack_graph(self):
        """规则声明的 cascade_source 必须真是 attack_graph._CASCADE_RULES 的源关键词。

        这是"规则表"与"已有攻击图"的一致性守卫：两边指的必须是同一类关系，
        不许规则表自己发明一套（否则图上级联边与事件触发会各说各话）。
        """
        from vulnclaw.core.attack_graph import _CASCADE_RULES
        from vulnclaw.core.capability_dispatch import trigger_rules

        sources = {src for src, _dsts in _CASCADE_RULES}
        bad = [f"{r.id} -> {r.cascade_source}" for r in trigger_rules()
               if r.cascade_source and r.cascade_source not in sources]
        assert not bad, f"cascade_source 不在 attack_graph._CASCADE_RULES 里: {bad}"


class TestRulesPositive:
    """每条规则的正向：给定 finding ⇒ 期望能力被投递。"""

    @pytest.mark.parametrize("rule_id", sorted(_POSITIVE))
    def test_rule_fires(self, rule_id):
        from vulnclaw.core.capability_dispatch import trigger_rules

        rule = next(r for r in trigger_rules() if r.id == rule_id)
        out, sink, _st = _run(dict(_POSITIVE[rule_id]))
        assert rule_id in out.rules, (
            f"规则 {rule_id} 未命中。finding={_POSITIVE[rule_id]}")
        delivered = set(sink.capabilities)
        assert delivered, f"规则 {rule_id} 命中了却没有投递任何任务（out={out!r}）"
        assert set(rule.capabilities) & delivered, (
            f"规则 {rule_id} 的能力 {rule.capabilities} 一个都没投递，实际投的是 {delivered}")


class TestRulesNegative:
    """每条规则的负向：无关 finding ⇒ 不触发。"""

    _NEGATIVE = {
        "ssrf_intranet": {
            # 有 SSRF 但证据里**没有**内网地址/端口/连接失败特征
            "type": "SSRF-疑似(url 参数回显自身地址)",
            "severity": "High",
            "url": "http://t.example/api/fetch?url=x",
            "parameter": "url",
            "evidence": "response contains the same url we sent",
        },
        "lfi_file_read": {
            "type": "安全响应头缺失",
            "severity": "Low",
            "url": "http://t.example/",
            "evidence": "missing X-Frame-Options",
        },
        "leak_credentials": {
            # 有泄露类类型，但证据里没有任何凭据/密钥特征
            "type": "Server 头版本泄露",
            "severity": "Low",
            "url": "http://t.example/",
            "evidence": "Server: nginx/1.18.0",
        },
        "sqli_confirmed": {
            # SQLi 但等级不够（Medium < High）
            "type": "SQL注入-疑似",
            "severity": "Medium",
            "url": "http://t.example/item?id=1",
            "parameter": "id",
            "evidence": "suspicious quote handling",
        },
        "backup_source_leak": {
            # 泄露类类型，但证据里没有源码/备份扩展名特征
            "type": "敏感信息泄露: 内网 IP",
            "severity": "Medium",
            "url": "http://t.example/",
            "evidence": "internal host 10.0.0.5 appears in a comment",
        },
        "upload_artifact": {
            "type": "CORS 配置错误",
            "severity": "High",
            "url": "http://t.example/api",
            "evidence": "Access-Control-Allow-Origin: *",
        },
        "xss_session": {
            "type": "CSRF 缺失 token",
            "severity": "High",
            "url": "http://t.example/form",
            "parameter": "csrf",
            "evidence": "no csrf token present",
        },
    }

    def test_negative_samples_cover_all_rules(self):
        from vulnclaw.core.capability_dispatch import trigger_rules

        ids = {r.id for r in trigger_rules()}
        assert set(self._NEGATIVE) == ids, (
            f"负向样本须与规则表一一对应；缺 {sorted(ids - set(self._NEGATIVE))}，"
            f"多 {sorted(set(self._NEGATIVE) - ids)}")

    @pytest.mark.parametrize("rule_id", sorted(_NEGATIVE))
    def test_rule_does_not_fire(self, rule_id):
        from vulnclaw.core.capability_dispatch import trigger_rules

        rule = next(r for r in trigger_rules() if r.id == rule_id)
        out, sink, _st = _run(dict(self._NEGATIVE[rule_id]))
        assert rule_id not in out.rules, (
            f"规则 {rule_id} 被不该命中它的 finding 触发了：{self._NEGATIVE[rule_id]}")
        overlap = set(rule.capabilities) & set(sink.capabilities)
        assert not overlap, (
            f"规则 {rule_id} 未命中，但它名下的能力 {overlap} 被投递了"
            f"（说明别的规则顺手投了同一能力，会让本用例假绿）")


# ==================================================================
# 真实引擎产出形态（逐字取自引擎源码，不是人造样本）
# ==================================================================
# 为什么必须单列这一组：TestRulesPositive 的人造样本统统写了 severity="High"，
# 于是"规则读 severity 而真实 finding 根本没有 severity"这类缺陷会被假绿掩盖。
# 下面每条样本都是从引擎落地处逐字抄回来的 dict（键名/键值/缺键都照原样）。
_REAL_SSRF = {
    # src/vulnclaw/engines/net_ssrf_engines.py:638-648 —— **没有 severity 键**，
    # 等级只用 engine_confidence="中" 表意（该文件 12 处 type 里仅 4 处带 severity）
    "url": "http://t.example/fetch?u=x",
    "parameter": "u",
    "payload": "http://127.0.0.1:6379",
    "port": 6379,
    "service": "redis",
    "type": "SSRF-内网服务发现(redis)",
    "engine_confidence": "中",
    "evidence": "端口 6379 可访问，服务: redis",
    "diff_ratio": 0.5,
}

_REAL_SQLI = {
    # src/vulnclaw/engines/web_injection_engines.py:708
    "url": "http://t.example/i?id=1",
    "parameter": "id",
    "type": "SQL注入-报错注入(')",
    "severity": "High",
    "evidence": "You have an error in your SQL syntax near '''",
}

_REAL_LFI = {
    # src/vulnclaw/engines/web_file_engines.py:266-278
    "url": "http://t.example/dl?file=a",
    "parameter": "file",
    "payload": "../../../../etc/passwd",
    "type": "文件包含-LFI(../../etc/passwd)",
    "severity": "High",
    "engine_confidence": "高",
    "evidence": "root:x:0:0:root:/root:/bin/bash",
    "file_read": True,
}

_REAL_CRED = {
    # src/vulnclaw/engines/input_content_engines.py:847
    "url": "http://t.example/.env",
    "parameter": "",
    "type": "敏感信息泄露: aws_key",
    "severity": "High",
    "evidence": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
}

_REAL_BACKUP = {
    # src/vulnclaw/engines/input_content_engines.py:897
    "url": "http://t.example/www.zip",
    "parameter": "",
    "payload": "www.zip",
    "type": "备份文件泄露: www.zip",
    "severity": "Medium",
    "evidence": "备份文件可访问 www.zip 1.2MB",
}


class TestRealEngineShapes:
    """真实引擎产出形态回归：用引擎源码里逐字的 finding 打规则表。

    这一组守的是两次实测缺陷（都是"人造样本全绿、真实数据从未生效"）：
      * 缺陷 A：SSRF 家族不写 severity ⇒ _severity_rank(None)=1 < medium，
        需求点名的第一条链路在真实数据上从未触发。修法是等级回落
        severity -> engine_confidence -> confidence（_effective_severity）。
      * 缺陷 B：target 模式按引擎逐个展开 ⇒ 一条 finding 连投 2~3 条同能力
        任务打同一 target（source_audit_chain 三引擎 = 3 条），还吃满
        max_per_finding，把后续 param 能力挤掉。修法是只投首个引擎 + 记账。
    """

    def test_real_ssrf_without_severity_fires(self):
        """真实 SSRF finding 缺 severity（只有 engine_confidence="中"）也要触发。"""
        assert "severity" not in _REAL_SSRF, "样本变了：真实 SSRF 又写 severity 了？"
        out, sink, _st = _run(dict(_REAL_SSRF))
        assert out.rules == ["ssrf_intranet"], (
            f"真实 SSRF finding 未触发 ssrf_intranet（等级回落失效）：{out.rules!r}")
        assert "intranet_service_probe" in sink.capabilities, (
            f"SSRF 命中却没唤醒内网端口探测：{sink.capabilities}")

    def test_real_sqli_lfi_cred_backup_fire(self):
        """其余四条真实链路逐条验证（规则 id 必须与需求点名的一致）。"""
        cases = [
            (_REAL_SQLI, "sqli_confirmed", "sqli_data_extraction"),
            (_REAL_LFI, "lfi_file_read", "file_read_chain"),
            (_REAL_CRED, "leak_credentials", "auth_surface_probe"),
            (_REAL_BACKUP, "backup_source_leak", "source_audit_chain"),
        ]
        for finding, rule_id, cap_id in cases:
            out, sink, _st = _run(dict(finding))
            assert rule_id in out.rules, (
                f"真实 finding type={finding.get('type')!r} 未命中 {rule_id}：{out.rules!r}")
            assert cap_id in sink.capabilities, (
                f"{rule_id} 命中却未唤醒 {cap_id}：{sink.capabilities}")

    def test_target_mode_capability_enqueues_exactly_one_task(self):
        """target 模式能力（多引擎）只投 1 条任务，不按引擎展开（缺陷 B）。"""
        from vulnclaw.core.capability_dispatch import awaken_capabilities

        # awaken_capabilities() 返回 dict（id -> AwakenCapability），按键取，别当序列迭代
        cap = awaken_capabilities()["source_audit_chain"]
        assert len(cap.engines) > 1, (
            "样本前提变了：source_audit_chain 不再有多个引擎，本用例需换能力")
        out, sink, st = _run(dict(_REAL_BACKUP))
        mine = [t for t in sink.tasks if t.get("trigger_capability") == "source_audit_chain"]
        assert len(mine) == 1, (
            f"target 模式能力投了 {len(mine)} 条同能力任务（会打同一 target 造成风暴）："
            f"{[t.get('engine') for t in mine]}")
        task = mine[0]
        assert task.get("type") == "global_scan"
        assert task.get("engine") == cap.engines[0], (
            f"投的不是优先级最高的首位引擎：{task.get('engine')!r} vs {cap.engines!r}")
        deferred = [r for r in st.records if r.get("action") == "deferred_engines"]
        assert deferred, "未展开的引擎没有记账（可观测性丢失）"
        assert deferred[0].get("engines") == list(cap.engines[1:])

    def test_target_mode_does_not_eat_per_finding_quota(self):
        """target 能力 + param 能力共存时，target 只占 1 个配额（缺陷 B 的实际损失）。"""
        st = _state(max_tasks=12, max_per_finding=2)
        sink = _Sink()
        # backup_source_leak 只带 source_audit_chain（target）；再补一条 SQLi（param）
        _run(dict(_REAL_BACKUP), state=st, sink=sink)
        _run(dict(_REAL_SQLI), state=st, sink=sink)
        caps = sink.capabilities
        assert "source_audit_chain" in caps and "sqli_data_extraction" in caps, (
            f"target 能力把配额吃满，param 能力投不出去：{caps}")
        assert st.suppressed.get("per_finding", 0) == 0, (
            f"配额被无谓消耗：{st.suppressed}")

    def test_engine_confidence_non_grade_text_does_not_count_as_severity(self):
        """回落链不许把非等级描述（"疑似真实漏洞"）当成 low 就停下。"""
        from vulnclaw.core.capability_dispatch import _effective_severity, _rank_known

        assert _rank_known("疑似真实漏洞") is None
        assert _rank_known("中") == 2 and _rank_known("高（WAF绕过）") == 3
        assert _effective_severity({"engine_confidence": "疑似真实漏洞"}) is None
        assert _effective_severity({"engine_confidence": "疑似真实漏洞", "confidence": "high"}) == "high"
        # severity 写了 low 就是 low，不许被 engine_confidence 覆盖
        assert _effective_severity({"severity": "Low", "engine_confidence": "高"}) == "Low"

class TestStormControl:
    """防风暴：去重 / 每轮预算 / 单条上限 / 封板。"""

    def test_same_finding_twice_enqueues_once(self):
        """同一 finding 落两次 ⇒ 只投递一次（能力 id + 四元组双键去重）。"""
        finding = dict(_POSITIVE["sqli_confirmed"])
        st = _state()
        sink = _Sink()
        _run(finding, state=st, sink=sink)
        n1 = len(sink.tasks)
        assert n1 >= 1

        out2, _s, _st = _run(dict(finding), state=st, sink=sink)
        assert len(sink.tasks) == n1, (
            f"同一 finding 二次落地竟又投递了 {len(sink.tasks) - n1} 条")
        reasons = {s["reason"] for s in out2.suppressed}
        assert "duplicate" in reasons, f"未记 duplicate 抑制原因: {out2.suppressed!r}"

    def test_different_parameter_is_not_a_duplicate(self):
        """不同 parameter = 另一个注入点 ⇒ 不应被去重键吞掉。"""
        st = _state()
        sink = _Sink()
        _run(dict(_POSITIVE["sqli_confirmed"], parameter="id"), state=st, sink=sink)
        n1 = len(sink.tasks)
        _run(dict(_POSITIVE["sqli_confirmed"], parameter="uid"), state=st, sink=sink)
        assert len(sink.tasks) > n1, "不同参数的同类 finding 被误判为重复"

    def test_budget_cap_stops_and_records(self):
        """预算 = 1 时只投 1 条；后续投递被拦下并**记账**（不是静默丢）。"""
        st = _state(max_tasks=1)
        sink = _Sink()
        for i, rule_id in enumerate(["sqli_confirmed", "lfi_file_read",
                                     "ssrf_intranet", "xss_session"]):
            f = dict(_POSITIVE[rule_id])
            f["url"] = f"http://t.example/p{i}"
            _run(f, state=st, sink=sink)
        assert len(sink.tasks) == 1, f"预算 1 却投递了 {len(sink.tasks)} 条"
        assert st.enqueued == 1
        assert st.budget_left == 0
        assert st.suppressed.get("budget", 0) >= 1, (
            f"预算耗尽必须记账，实际 {st.suppressed}")

    def test_max_per_finding_caps_one_finding(self):
        """单条 finding 上限：命中多能力时也不许无限展开。"""
        st = _state(max_tasks=12, max_per_finding=1)
        sink = _Sink()
        # leak_credentials 规则本身带 2 个能力（credential_reuse=param /
        # auth_surface_probe=target）；上限 1 ⇒ 只投 1 条。
        # ⚠️ 必须补 parameter：原样本 parameter="" 会让 param 模式的
        # credential_reuse 先被 no_target 拦下（无注入点 = 无可执行内容），
        # 第 2 条能力根本走不到 per_finding 判据 —— 用例会退化成"假通过"。
        _run(dict(_POSITIVE["leak_credentials"], parameter="file"), state=st, sink=sink)
        assert len(sink.tasks) == 1, (
            f"max_per_finding=1 却投了 {len(sink.tasks)} 条: {sink.capabilities}")
        assert st.suppressed.get("per_finding", 0) >= 1

    def test_sealed_queue_is_refused(self):
        """队列已封板（sentinel 已进堆）⇒ 不投递，避免幽灵任务。"""
        out, sink, st = _run(dict(_POSITIVE["sqli_confirmed"]), sealed=True)
        assert not sink.tasks, "封板后仍投递了任务（这些任务永远不会被执行）"
        assert st.suppressed.get("sealed", 0) >= 1
        assert any(s["reason"] == "sealed" for s in out.suppressed)

    def test_budget_zero_disables_delivery_but_keeps_record(self):
        st = _state(max_tasks=0)
        sink = _Sink()
        out, _s, _st = _run(dict(_POSITIVE["sqli_confirmed"]), state=st, sink=sink)
        assert not sink.tasks
        assert st.suppressed.get("budget", 0) >= 1
        assert "sqli_confirmed" in out.rules, "规则匹配本身仍应记录（可观测）"

    def test_state_records_are_bounded(self):
        """记账列表有界（长驻进程不许无界膨胀）。"""
        st = _state()
        for i in range(500):
            st.note("noop", i=i)
        assert len(st.records) <= st._MAX_RECORDS


class TestScope:
    """scope 执法：越界一律不投递（复用 url_in_scope 口径）。"""

    def test_out_of_scope_is_refused(self):
        out, sink, st = _run(dict(_POSITIVE["sqli_confirmed"]), scope=False)
        assert not sink.tasks, "越界目标竟被投递了能力任务"
        assert st.suppressed.get("scope", 0) == 1
        assert any(s["reason"] == "scope" for s in out.suppressed)

    def test_empty_url_is_refused(self):
        out, sink, st = _run(dict(_POSITIVE["sqli_confirmed"], url=""))
        assert not sink.tasks
        assert any(s["reason"] == "scope" for s in out.suppressed)

    def test_real_url_in_scope_helper_is_used_by_default(self, monkeypatch):
        """默认 scope_check 必须是平台既有的 core.http_client.url_in_scope。

        这条守的是"单一口径"：触发器若自己实现一份 scope 判定，
        会与 E5 / taskgen 的预过滤分裂（本项目已记录过同型缺陷）。
        """
        from vulnclaw.core import http_client
        from vulnclaw.core.capability_dispatch import trigger_finding

        called = []

        def _fake(url, scope_entries=None):
            called.append(url)
            return True

        monkeypatch.setattr(http_client, "url_in_scope", _fake)
        st = _state()
        sink = _Sink()
        trigger_finding(dict(_POSITIVE["sqli_confirmed"]), state=st, enqueue=sink.enqueue)
        assert called, "默认 scope_check 没有走 core.http_client.url_in_scope"
        assert sink.tasks


class _FakeQueue:
    """最小队列替身：只记 add_task 调用（真投递走 create_task，故用 await 驱动）。"""

    _production_done = False

    def __init__(self) -> None:
        self.added = []

    async def add_task(self, task_data, priority=5):
        self.added.append((task_data, priority))
        return "task_fake_1"


def _mk_orch():
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    o = V100Orchestrator.__new__(V100Orchestrator)
    o.target = "http://t.example"
    o.findings = []
    o._finding_keys = set()
    o._seen_ut = set()
    o._seen_st = set()
    o._funnel = {}
    o._bandit = None
    o._checkpoint = None
    o._pending_verify = []
    o.task_queue = _FakeQueue()
    return o


class TestSwitch:
    """可关闭：开关关闭时 orchestrator 侧第一行短路。"""

    def test_settings_default_on_and_documented(self):
        from vulnclaw.config.settings import settings

        assert settings.capability_trigger_enabled is True, (
            "默认值变了？依据写在 settings.py 的 S2b 注释里，改了要同步改理由")
        assert int(settings.capability_trigger_max_tasks) > 0
        assert int(settings.capability_trigger_max_per_finding) >= 1
        assert 1 <= int(settings.capability_trigger_priority) <= 10

    def test_disabled_switch_blocks_enqueue(self, monkeypatch):
        """开关 False ⇒ _trigger_capabilities_for_finding 不投递任何任务。"""
        from vulnclaw.config.settings import settings

        monkeypatch.setattr(settings, "capability_trigger_enabled", False)
        o = _mk_orch()

        async def _go():
            o._trigger_capabilities_for_finding(dict(_POSITIVE["sqli_confirmed"]))
            await asyncio.sleep(0)

        asyncio.run(_go())
        assert not o.task_queue.added, (
            f"开关关闭仍投递了 {len(o.task_queue.added)} 条任务")
        assert not hasattr(o, "_cap_trigger_state"), (
            "开关关闭时不应创建触发状态对象（零成本短路）")


class TestWiring:
    """接线锚点：钩子必须真在 _add_finding 的"新增"分支里。"""

    def test_hook_is_inside_add_finding_new_branch(self):
        """AST：触发调用必须出现在 _add_finding 内，且与插件事件**同级缩进**。"""
        tree = ast.parse(_ORCH.read_text(encoding="utf-8"))
        fn = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_add_finding":
                fn = node
                break
        assert fn is not None, "orchestrator 里找不到 _add_finding（接线锚点失效）"

        calls = [n for n in ast.walk(fn)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "_trigger_capabilities_for_finding"]
        assert len(calls) == 1, (
            f"_add_finding 里应有且只有 1 处触发调用，实际 {len(calls)} 处")

        plugin = [n for n in ast.walk(fn)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                  and n.func.id == "dispatch_plugin_event_sync"]
        assert plugin, "找不到 dispatch_plugin_event_sync（新增分支锚点缺失）"
        assert calls[0].col_offset == plugin[0].col_offset, (
            "触发调用与插件事件不在同一分支/同一缩进 —— 可能被放到了判重之前"
            f"（会重复唤醒）：{calls[0].col_offset} vs {plugin[0].col_offset}")

    def test_trigger_method_exists(self):
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

        assert hasattr(V100Orchestrator, "_trigger_capabilities_for_finding"), (
            "_add_finding 调用了不存在的方法 ⇒ 每次入库都会走 except 分支（静默失效）")

    def test_add_finding_reaches_trigger(self):
        """真跑 _add_finding：一条 SQLi 落库后，队列里应出现唤醒任务。"""
        o = _mk_orch()

        async def _go():
            o._add_finding(dict(_POSITIVE["sqli_confirmed"]))
            await asyncio.sleep(0)
            await asyncio.sleep(0)

        asyncio.run(_go())
        assert o.findings, "finding 未入库（前置条件不成立）"
        assert o.task_queue.added, "finding 入库后没有投递任何唤醒任务 —— 接线未生效"
        cap = [t[0].get("trigger_capability") for t in o.task_queue.added]
        assert "sqli_data_extraction" in cap, f"投递的能力不对: {cap}"
        task, prio = o.task_queue.added[0]
        assert task.get("source") == "capability_trigger"
        assert task.get("type") in ("engine_bundle", "global_scan")
        assert 1 <= int(prio) <= 10

    def test_duplicate_finding_does_not_rewake(self):
        """同一条 finding 落两次（证据相同）⇒ 第二次在判重层就被合并，不再唤醒。"""
        o = _mk_orch()
        f = dict(_POSITIVE["sqli_confirmed"])

        async def _go():
            o._add_finding(dict(f))
            await asyncio.sleep(0)
            n1 = len(o.task_queue.added)
            o._add_finding(dict(f))     # 证据完全相同 ⇒ 证据合并分支 return
            await asyncio.sleep(0)
            return n1

        n1 = asyncio.run(_go())
        assert n1 >= 1
        assert len(o.task_queue.added) == n1, (
            f"重复落地又投递了 {len(o.task_queue.added) - n1} 条（判重层没拦住）")

    def test_no_running_loop_does_not_break_add_finding(self):
        """同步上下文（无事件循环）里入库不得抛异常、也不得投递幽灵任务。"""
        o = _mk_orch()
        o._add_finding(dict(_POSITIVE["sqli_confirmed"]))
        assert o.findings, "无事件循环时 finding 入库失败"
        assert not o.task_queue.added, (
            "无事件循环却投递了任务（会落进永不运行的循环 = 幽灵任务）")


class TestAnchorLiveness:
    """元测试：把实现摘掉 ⇒ 正向用例必须变红（"红一次"的可复跑版本）。"""

    def test_removing_trigger_breaks_positive(self, monkeypatch):
        """把 trigger_finding 换成"什么都不做" ⇒ 正向断言必须失败。"""
        from vulnclaw.core import capability_dispatch as cd

        def _dead(*_a, **_k):
            return cd.TriggerOutcome()

        monkeypatch.setattr(cd, "trigger_finding", _dead)
        out, sink, _st = _run(dict(_POSITIVE["sqli_confirmed"]))
        assert not sink.tasks, "对照不成立：触发器被摘掉后仍投递了任务"
        assert not out.rules, "对照不成立：空的 TriggerOutcome 竟带规则"

    def test_removing_rules_breaks_match(self, monkeypatch):
        """把规则表清空 ⇒ match_rules 必须返回空（正向用例随之变红）。"""
        from vulnclaw.core import capability_dispatch as cd

        monkeypatch.setattr(cd, "_TRIGGER_RULES", ())
        assert cd.match_rules(dict(_POSITIVE["sqli_confirmed"])) == [], (
            "规则表清空后仍匹配出规则 ⇒ 匹配逻辑没有真的依赖规则表")
