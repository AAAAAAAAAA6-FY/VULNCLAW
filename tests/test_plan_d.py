# -*- coding: utf-8 -*-
"""D 方案契约测试：调度护栏 / 引擎目标域硬约束 / 报告证据运营。

覆盖：
  - D2 域硬约束（scope 空 → 仅主域/子域；scope 配置 → 白名单 + 主域）
  - D1 粘滞簿记（达阈值入黑名单）
  - D1 执行入口粘滞跳过（墓碑命中不占 worker）
  - D3 证据链多源合并 + 截断
  - D3 sigma 分档（实锤高优先 / pending_review 降档）
"""
from tests.lab import LOOPBACK_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio


from vulnclaw.ai.orchestration.phases import phases_executor as pe
from vulnclaw.ai.orchestration.phases import phases_report as pr
from vulnclaw.core.settings import settings


class _FakeSelf:
    """最小钳：D2 依赖 self.target 与 parse_scope()（settings 读取，测试用 monkeypatch）。"""

    def __init__(self, target: str):
        self.target = target
        self._processed_params = set()
        self._sticky_fail_counter = {}
        self._sticky_blacklist = set()
        self._task_pick_ts = {}
        self._dbg_workers = {}


# ---------------- D2: 引擎目标域硬约束 ----------------
def test_engine_target_allowed_scope_empty(monkeypatch):
    """scope 未配置 → 主域/子域放行，外域拒绝（fail-closed）。"""
    monkeypatch.setattr(settings, "allowed_scope", "")
    s = _FakeSelf("https://example.com/")
    ok, _ = pe._engine_task_target_allowed(s, {"target": "https://example.com/x?a=1"})
    assert ok
    ok, _ = pe._engine_task_target_allowed(s, {"target": "https://sub.example.com/y"})
    assert ok
    ok, reason = pe._engine_task_target_allowed(s, {"target": "https://acunetix.com/scan"})
    assert not ok
    assert "acunetix.com" in reason


def test_engine_target_allowed_with_scope(monkeypatch):
    """ALLOWED_SCOPE 是**上界**、不是授权（2026-10-06 P0 语义修正）。

    ⛔ 本用例原断言期待 `x.audible.com` **放行**（因 `*.audible.com` 在 ALLOWED_SCOPE 里）——
       那正是 P0 越界事故的语义：靶标 `127.0.0.1` 时，白名单里的
       `signup.ticketmaster.com` 被当成"已授权"，于是**对第三方生产站发了注入 payload**
       （实测 35 条带 SQL payload 的请求越界，事故档案见
       `docs/records/incidents/2026-10-07-allowed-scope-treated-as-authorization.md`）。
    ⇒ 现语义：授权 = **上界 ∧ 显式目标**，白名单里的域**不再自动获得发包权**。
    """
    monkeypatch.setattr(settings, "allowed_scope", "example.com, *.audible.com")
    s = _FakeSelf("https://example.com/")
    # 显式目标（含其子域）→ 放行
    assert pe._engine_task_target_allowed(s, {"target": "https://a.example.com/z"})[0]
    # ⛔ 关键回归断言：**在白名单里但不是显式目标** → 必须拒绝（这是 P0 的语义本身）
    ok, reason = pe._engine_task_target_allowed(s, {"target": "https://x.audible.com/q"})
    assert not ok, "ALLOWED_SCOPE 里的域被当成授权 ⇒ 这就是 P0 越界事故的语义"
    assert "未获授权" in reason
    # 越出上界 / 无关域 → 拒绝
    assert not pe._engine_task_target_allowed(s, {"target": "https://audible2.com/q"})[0]
    assert not pe._engine_task_target_allowed(s, {"target": "https://notexample.com/"})[0]


def test_engine_target_allowed_no_host_passes():
    """相对路径无 host → 放行（交由请求层拼接判定）。"""
    s = _FakeSelf("https://example.com/")
    assert pe._engine_task_target_allowed(s, {"target": "/static/app.js"})[0]


def test_engine_target_port_isolation(monkeypatch):
    """同主机多靶场：主目标显式端口时，异端口任务拒绝（防跨靶场串扫）。

    ⚠️ 2026-10-06 语义修正后，异端口在**外层**被"不在显式目标内"更早拦下
       ⇒ 本用例改为断言「拒绝 + 原因指向显式目标」；
       **端口语义本身另由 `test_authority_allows_port_semantics` 直接钉住**（保留可测性）。
    """
    monkeypatch.setattr(settings, "allowed_scope", "")
    s = _FakeSelf("http://127.0.0.1:8791/")
    assert pe._engine_task_target_allowed(s, {"target": "http://127.0.0.1:8791/x"})[0]
    ok, reason = pe._engine_task_target_allowed(s, {"target": LOOPBACK_BASE + "/xss"})
    assert not ok
    assert "未获授权" in reason or "端口" in reason
    # 主目标无显式端口（默认 80/443）时不启用端口隔离（兼容普通域名扫描）
    s2 = _FakeSelf("https://example.com/")
    assert pe._engine_task_target_allowed(s2, {"target": "https://example.com:8443/x"})[0]


def test_authority_allows_port_semantics():
    """直接钉住**端口语义**（2026-10-06 修复时明确保留，原实现已有）。

    为什么单独测：外层 `_engine_task_target_allowed` 会先用"不在显式目标内"拦下异端口，
    因此端口比对是否真的还在，**只有直接调 `_authority_allows` 才能证明**。
    口径：**只在两侧都显式给出端口时才比对** —— 任一侧是默认端口则不因此拒绝
    （否则 `http://127.0.0.1/x` 会被 `target=http://127.0.0.1:18997/` 误拒，那是回归）。
    """
    A = pe._authority_allows
    # 两侧都显式给端口且不同 → 拒绝（防本地多靶场串扫）
    assert not A(LOOPBACK_BASE + "/x", ["http://127.0.0.1:8791/"])
    # 端口一致 → 放行
    assert A("http://127.0.0.1:8791/x", ["http://127.0.0.1:8791/"])
    # 任一侧是默认端口（由 scheme 推出）→ 不因此拒绝
    assert A("http://127.0.0.1/x", ["http://127.0.0.1:18997/"])
    # 授权 apex 覆盖其子域
    assert A("https://a.example.com/z", ["https://example.com/"])
    # 外域拒绝
    assert not A("https://evil.net/x", ["https://example.com/"])
    # 无 host 拒绝
    assert not A("/static/app.js", ["https://example.com/"])



# ---------------- D1: 粘滞剔除 ----------------
def test_sticky_blacklist_after_two_failures():
    """同键任务累计 2 次失败 → 入墓碑黑名单。"""
    obj = _FakeSelf("https://example.com/")
    task = {"engine": "xss", "target": "https://example.com/x", "param": "p"}
    pe._sticky_mark_failed(obj, task)
    assert not obj._sticky_blacklist
    pe._sticky_mark_failed(obj, task)
    assert obj._sticky_blacklist == {("xss", "https://example.com/x", "p")}


def test_sticky_check_skips_blacklisted(monkeypatch):
    """墓碑命中 → _execute_engine_check 入口直接跳过。"""
    monkeypatch.setattr(settings, "sticky_fail_threshold", 2)
    s = _FakeSelf("https://example.com/")
    s._sticky_blacklist.add(("sqli", "https://example.com/x", "id"))
    res = asyncio.run(pe._execute_engine_check(s, {"engine": "sqli", "target": "https://example.com/x", "param": "id"}))
    assert res is None


# ---------------- D3: 证据运营 ----------------
def test_sigma_buckets():
    """实锤证据高优先分档 / 普通证据低分档。"""
    truth = pr._sigma_score({
        "exploited": True, "cross_confirmed": True,
        "evidence": "resp=1", "ai_verdict": "真实漏洞", "severity": "High",
    })
    assert truth[0] >= 5
    assert "实锤" in truth[1]
    downgrade = pr._sigma_score({"pending_review": True, "severity": "High", "evidence": "x"})
    assert downgrade[0] <= 0
    assert "低" in downgrade[1]


def test_aggregate_evidence_merges_sources():
    """多源证据合并为带前缀的证据链。"""
    chain = pr._build_evidence_chain({
        "evidence": "GET /x 200",
        "nuclei_result": "template-id hit",
        "ai_verdict": "high",
    }, cap_len=4000)
    joined = "\n".join(chain)
    assert "引擎证据" in joined
    assert "Nuclei 原始输出" in joined
    assert "AI 裁决" in joined


def test_aggregate_evidence_truncates():
    """证据链总长按 cap 截断。"""
    big = "A" * 6000
    chain = pr._build_evidence_chain({"evidence": big, "nuclei_result": "b"}, cap_len=100)
    joined = "\n".join(chain)
    assert len(joined) <= 100
