# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""分布式**安全边界**守卫测试（2026-10-03，fail-closed 加固）。

背景（审计实测）：master 往 Redis Stream 投任务、worker ``xreadgroup`` 消费后建 DAG 节点
执行引擎。此前消费侧 ``json.loads`` 后**直接使用**，``validate_envelope`` 只告警不阻断，
而 ``dag/executor.py`` 的执行器表里 ``url_in_scope`` / ``danger_guard`` /
``require_approval`` / ``compliance_mode`` **零命中** ⇒
"能连到 Redis 的人可以投递 ``{"type":"attack_engine","target":"http://任意主机"}``，
让 worker 对越界目标跑全套攻击/验证/侦察节点"。

本文件锁死四条不变量（**每条都带负控**：合法目标 / 合法信封必须照旧通过）：

1. ``test_dag_node_executor_rejects_out_of_scope_target``
   —— 节点级 scope 闸门（``dag/executor.NODE_EXECUTORS`` 统一包一层）+ error 台账；
2. ``test_validate_envelope_blocks_fatal_violations``
   —— worker 消费侧信封**致命即阻断**（丢弃 + ACK + 记 error），不再"仍执行"；
3. ``test_dangerous_flag_not_self_granted``
   —— ``params["dangerous"]`` 只是申请，须过本地危险操作门卫（投递方不能自我提权）；
4. ``test_distributed_runner_refuses_out_of_scope_submit``
   —— 提交端 scope 预检（与单机路径同一口径），失败即拒本次提交。

外加：任务 HMAC 签名（配置 key 时 fail-closed，未配置时**不破坏单机默认用法**）
与 deploy 清单的 Secret 注入断言。
"""
import json
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from vulnclaw.core.http_client import settings as _http_settings  # parse_scope 读的就是这个对象
from vulnclaw.distributed.worker import DistributedWorker

_PREFIX = "vulnclaw"
_STREAM_KEY = f"{_PREFIX}:tasks"
_GROUP_NAME = f"{_PREFIX}:workers"

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _FakeRedis:
    """纯 mock Redis 客户端（不连真实 Redis）。"""

    def __init__(self):
        self.ping = AsyncMock(return_value=True)
        self.set = AsyncMock()
        self.setnx = AsyncMock(return_value=True)
        self.get = AsyncMock()
        self.hset = AsyncMock()
        self.setex = AsyncMock()
        self.xgroup_create = AsyncMock()
        self.xadd = AsyncMock()
        self.xreadgroup = AsyncMock()
        self.xack = AsyncMock()
        self.delete = AsyncMock()
        self.rpush = AsyncMock()
        self.close = AsyncMock()


@pytest.fixture
def fake_redis(monkeypatch):
    fake = _FakeRedis()
    monkeypatch.setattr("redis.asyncio.from_url", lambda *a, **k: fake)
    return fake


async def _connected_worker(fake):
    w = DistributedWorker(redis_url="redis://localhost:6379/0", prefix=_PREFIX)
    await w._connect()
    return w


def _enqueue(fake, msg_id, payload):
    """把一条任务消息放进 fake 队列。"""
    fake.xreadgroup.return_value = [
        [_STREAM_KEY, [(msg_id, {"task": json.dumps(payload, default=str)})]]
    ]


# ============================================================
# 1. 节点级 scope 闸门（dag/executor）
# ============================================================
class TestDagNodeScopeGate:

    @pytest.mark.asyncio
    async def test_dag_node_executor_rejects_out_of_scope_target(self, monkeypatch, tmp_path):
        """越界目标 ⇒ 拒绝执行 + 留 error 台账。"""
        import vulnclaw.dag.executor as exec_mod
        from vulnclaw.dag.context import DAGContext
        from vulnclaw.dag.graph import DAGNode, NodeType

        monkeypatch.setattr(_http_settings, "allowed_scope", "example.com")
        # 死信目录指到 tmp_path，避免污染 _runtime_cache
        monkeypatch.setattr(exec_mod, "dead_letter_dir", lambda: str(tmp_path))

        node = DAGNode(
            node_id="n-oor", node_type=NodeType.SUBGRAPH,
            name="越界节点", target="https://evil.net/x",
        )
        with pytest.raises(exec_mod.NodeScopeViolation) as ei:
            await exec_mod.NODE_EXECUTORS[NodeType.SUBGRAPH](node, DAGContext())
        assert "越界" in str(ei.value)

        # error 台账：死信 jsonl 里有本次拒绝记录
        ledger = tmp_path / "scope_guard.jsonl"
        assert ledger.is_file(), "拒绝越界节点未留 error 台账"
        record = json.loads(ledger.read_text(encoding="utf-8").strip().splitlines()[0])
        assert record["reason"] == "scope_violation"
        assert record["node_id"] == "n-oor"
        assert "evil.net" in record["error"]

        # 闸门挂在**执行器表**上 ⇒ 连 attack 节点也在动手前被拒（不会发起任何请求）
        attack = DAGNode(
            node_id="n-atk", node_type=NodeType.ATTACK,
            name="攻击节点", target="http://evil.net/",
        )
        with pytest.raises(exec_mod.NodeScopeViolation):
            await exec_mod.NODE_EXECUTORS[NodeType.ATTACK](attack, DAGContext())

        # 负控：in-scope 目标照旧执行
        ok = DAGNode(
            node_id="n-ok", node_type=NodeType.SUBGRAPH,
            name="合规节点", target="https://www.example.com/x",
        )
        res = await exec_mod.NODE_EXECUTORS[NodeType.SUBGRAPH](ok, DAGContext())
        assert res["status"] == "expanded" and res["subgraph_id"] == "n-ok"

    @pytest.mark.asyncio
    async def test_scope_gate_is_noop_when_scope_unset(self, monkeypatch):
        """负控：**未配置 ALLOWED_SCOPE 时闸门恒放行**（不收紧单机 / 靶场默认用法）。"""
        from vulnclaw.dag.context import DAGContext
        from vulnclaw.dag.graph import DAGNode, NodeType
        import vulnclaw.dag.executor as exec_mod

        monkeypatch.setattr(_http_settings, "allowed_scope", "")
        node = DAGNode(
            node_id="n-free", node_type=NodeType.SUBGRAPH,
            name="自由目标", target="https://any.example/x",
        )
        res = await exec_mod.NODE_EXECUTORS[NodeType.SUBGRAPH](node, DAGContext())
        assert res["subgraph_id"] == "n-free"

    def test_scope_gate_preserves_executor_identity(self):
        """守卫用 functools.wraps ⇒ __name__ 不变（test_sprint2/3 直接断言它）。"""
        import inspect

        from vulnclaw.dag.executor import NODE_EXECUTORS
        from vulnclaw.dag.graph import NodeType

        assert NODE_EXECUTORS[NodeType.SUBGRAPH].__name__ == "execute_subgraph_node"
        assert NODE_EXECUTORS[NodeType.ATTACK].__name__ == "execute_attack_node"
        assert inspect.iscoroutinefunction(NODE_EXECUTORS[NodeType.ATTACK])

    def test_scope_gate_also_covers_params_target(self, monkeypatch):
        """params 里的 target/domain 同样纳入判定（执行器真正发请求的字段）。"""
        from vulnclaw.dag.graph import DAGNode, NodeType
        import vulnclaw.dag.executor as exec_mod

        monkeypatch.setattr(_http_settings, "allowed_scope", "example.com")
        node = DAGNode(
            node_id="n-p", node_type=NodeType.RECON_SUB,
            name="子域收集", target="https://www.example.com/",
            params={"domain": "evil.net"},
        )
        assert exec_mod.node_scope_violations(node) == ["out_of_scope:params.domain=http://evil.net"]
        # 负控：同节点把 domain 换成 in-scope 即通过
        node.params = {"domain": "api.example.com"}
        assert exec_mod.node_scope_violations(node) == []


# ============================================================
# 2. 消费侧信封 fail-closed（distributed/worker）
# ============================================================
class TestWorkerEnvelopeFailClosed:

    @pytest.mark.asyncio
    async def test_validate_envelope_blocks_fatal_violations(self, fake_redis, monkeypatch):
        """致命信封 ⇒ 丢弃 + ACK + 记 error，**绝不进入执行链路**。"""
        monkeypatch.setattr(_http_settings, "allowed_scope", "example.com")
        w = await _connected_worker(fake_redis)

        # ① 结构不合法（缺 type）+ 目标越界
        _enqueue(fake_redis, "msg-bad", {"task_id": "t-bad", "target": "https://evil.net/x"})
        assert await w.pull_task(timeout=0) is None

        fake_redis.xack.assert_awaited_once_with(_STREAM_KEY, _GROUP_NAME, "msg-bad")
        assert w._tasks_failed == 1
        assert w._current_task is None
        assert w._current_msg_id is None
        # assigned 记录一次都不该写（写了就意味着进入了执行链路）
        fake_redis.set.assert_not_awaited()

        # error 台账：写进 result key，Master 立刻拿到 rejected 而不是空等超时
        result_key, result_payload = fake_redis.setnx.await_args.args
        assert result_key == f"{_PREFIX}:result:t-bad"
        recorded = json.loads(result_payload)
        assert recorded["status"] == "rejected"
        assert "missing:type" in recorded["error"]
        assert "out_of_scope:target=https://evil.net/x" in recorded["error"]

    @pytest.mark.asyncio
    async def test_capability_without_executor_is_fatal(self, fake_redis):
        """能力声明与实现不一致（``deserialization`` 在默认 capabilities 里却无执行器）⇒ 拒。"""
        from vulnclaw.dag.graph import NodeType
        from vulnclaw.dag.executor import NODE_EXECUTORS

        assert NodeType.DESERIALIZATION not in NODE_EXECUTORS, (
            "若将来补上 deserialization 执行器，本用例的前提失效，请同步更新")

        w = await _connected_worker(fake_redis)
        _enqueue(fake_redis, "msg-unk", {"task_id": "t-unk", "type": "deserialization"})
        assert await w.pull_task(timeout=0) is None
        fake_redis.xack.assert_awaited_once_with(_STREAM_KEY, _GROUP_NAME, "msg-unk")
        assert "no_executor_for_node_type:deserialization" in json.loads(
            fake_redis.setnx.await_args.args[1])["error"]

    @pytest.mark.asyncio
    async def test_opaque_type_is_not_dropped_at_envelope_stage(self, fake_redis):
        """负控：协议层的不透明 type（合成名）**不在信封阶段被丢**，仍进执行链路并干净失败。

        这条是刻意保留的兼容口径：``type`` 解析不出 NodeType 时执行会抛 ValueError →
        ``execute_task`` 收敛成 ``status=failed`` → 正常 ACK，不会重投空转。
        """
        w = await _connected_worker(fake_redis)
        _enqueue(fake_redis, "msg-opq", {"task_id": "t-opq", "type": "scan"})
        task = await w.pull_task(timeout=0)
        assert task is not None and task["task_id"] == "t-opq"

        result = await w.execute_task(task)
        assert result["status"] == "failed"
        assert "未知节点类型" in result["error"]
        assert w._tasks_failed == 1

    @pytest.mark.asyncio
    async def test_default_single_machine_flow_unaffected(self, fake_redis, monkeypatch):
        """**默认单机用法回归**（最关键的一条负控）。

        前提：``ALLOWED_SCOPE`` 未配置（项目默认，``.env`` 之外干净环境）
        + 未配置 ``DISTRIBUTED_TASK_HMAC_KEY``。
        期望：``runners/distributed_runner.py`` 真实投递的三类任务
        （recon_sub / recon_alive / attack_engine）经 master 投递 → worker 消费，
        **一条都不被拒、不被改写**（无 signature 字段、_tasks_failed=0）。
        """
        from vulnclaw.distributed.master import DistributedMaster

        monkeypatch.delenv("DISTRIBUTED_TASK_HMAC_KEY", raising=False)
        monkeypatch.setattr(_http_settings, "allowed_scope", "")

        master = DistributedMaster(redis_url="redis://localhost:6379/0", prefix=_PREFIX)
        master._redis = fake_redis
        worker = await _connected_worker(fake_redis)

        target = "http://127.0.0.1:8000"          # 本机靶场：回环，url_in_scope 恒放行
        domain = "127.0.0.1:8000"
        params = {"prefix": domain, "domain": domain, "target": target}
        for t in ({"task_id": "recon_sub_1", "type": "recon_sub", "name": "子域名收集"},
                  {"task_id": "alive_1", "type": "recon_alive", "name": "存活探测"},
                  {"task_id": "attack_1", "type": "attack_engine", "name": "漏洞攻击检测"}):
            await master.submit_task({**t, "target": target, "params": dict(params)})

        assert fake_redis.xadd.await_count == 3
        payloads = [json.loads(c.args[1]["task"]) for c in fake_redis.xadd.await_args_list]
        assert all("signature" not in p for p in payloads), "未配 key 时不该写签名"

        pulled = []
        for i, payload in enumerate(payloads):
            fake_redis.xreadgroup.return_value = [
                [_STREAM_KEY, [(f"msg-{i}", {"task": json.dumps(payload)})]]
            ]
            task = await worker.pull_task(timeout=0)
            assert task is not None, f"默认用法下 {payload['type']} 被误拒"
            pulled.append(task["type"])

        assert pulled == ["recon_sub", "recon_alive", "attack_engine"]
        assert worker._tasks_failed == 0
        assert fake_redis.setnx.await_count == 0, "默认用法下不该写任何 rejected 台账"

    @pytest.mark.asyncio
    async def test_malformed_json_is_acked_not_requeued_forever(self, fake_redis):
        """非法 JSON 此前会抛出去 ⇒ 消息永不 ACK ⇒ 每轮轮询重复投递（空转 + 日志洪水）。"""
        w = await _connected_worker(fake_redis)
        fake_redis.xreadgroup.return_value = [
            [_STREAM_KEY, [("msg-bad-json", {"task": "{not json"})]]
        ]
        assert await w.pull_task(timeout=0) is None
        fake_redis.xack.assert_awaited_once_with(_STREAM_KEY, _GROUP_NAME, "msg-bad-json")
        assert w._tasks_failed == 1

    @pytest.mark.asyncio
    async def test_valid_envelope_still_executes(self, fake_redis, monkeypatch):
        """负控：合法信封（含前向兼容的未知字段）必须照旧放行。"""
        monkeypatch.setattr(_http_settings, "allowed_scope", "example.com")
        w = await _connected_worker(fake_redis)
        _enqueue(fake_redis, "msg-ok", {
            "task_id": "t-ok",
            "type": "attack_engine",          # 别名 → NodeType.ATTACK
            "target": "https://www.example.com/",
            "params": {"prefix": "www.example.com"},
            "future_field": 1,                 # 只该是 unknown: 告警
        })
        task = await w.pull_task(timeout=0)
        assert task is not None
        assert task["task_id"] == "t-ok"
        assert task["status"] == "running"
        assert w._current_msg_id == "msg-ok"
        assert w._tasks_failed == 0
        fake_redis.set.assert_awaited_once()   # assigned 记录正常写
        assert fake_redis.setnx.await_count == 0  # 没被拒 ⇒ 不写 rejected 台账

    @pytest.mark.asyncio
    async def test_worker_rejects_unsigned_task_when_key_configured(self, fake_redis, monkeypatch):
        """配置签名 key 后：没签名的任务（= 第三方伪造投递）必须被拒。"""
        from vulnclaw.distributed import TASK_HMAC_ENV, sign_task

        monkeypatch.setenv(TASK_HMAC_ENV, "unit-test-key")
        w = await _connected_worker(fake_redis)

        # 负控：同一把 key 签过的任务照旧放行
        _enqueue(fake_redis, "msg-signed", sign_task({
            "task_id": "t-signed", "type": "subgraph", "target": "",
        }))
        assert await w.pull_task(timeout=0) is not None

        # 未签名 / 被篡改 ⇒ 拒
        fake_redis.setnx.reset_mock()
        _enqueue(fake_redis, "msg-forged", {"task_id": "t-forged", "type": "subgraph"})
        assert await w.pull_task(timeout=0) is None
        assert "signature_invalid_or_missing" in json.loads(fake_redis.setnx.await_args.args[1])["error"]


# ============================================================
# 3. dangerous 不得由投递方决定
# ============================================================
class TestDangerousNotSelfGranted:

    def test_dangerous_flag_not_self_granted(self, monkeypatch):
        from vulnclaw.core.danger_guard import guard
        from vulnclaw.dag.executor import resolve_dangerous_flag
        from vulnclaw.dag.graph import DAGNode, NodeType

        node = DAGNode(
            node_id="n-deep", node_type=NodeType.EXPLOIT_DEEP,
            name="深度利用", target="https://www.example.com/",
        )
        # 默认口径：COMPLIANCE_MODE=ON（硬上限）+ DANGEROUS_MODE=deny
        monkeypatch.setattr(guard, "_compliance", True)
        monkeypatch.setattr(guard, "_mode", "deny")
        assert resolve_dangerous_flag(node, {"dangerous": True}) is False
        assert resolve_dangerous_flag(node, {}) is False

        # 负控：操作者**本机**显式放行（COMPLIANCE_MODE=0 + DANGEROUS_MODE=allow）才为真
        monkeypatch.setattr(guard, "_compliance", False)
        monkeypatch.setattr(guard, "_mode", "allow")
        assert resolve_dangerous_flag(node, {"dangerous": True}) is True
        assert resolve_dangerous_flag(node, {}) is False   # 没申请就还是不申请

    @pytest.mark.asyncio
    async def test_deep_exploit_node_ignores_self_granted_dangerous(self, monkeypatch):
        """端到端：params={"dangerous": True} 在合规模式下**不会**真的执行利用。"""
        from vulnclaw.core.danger_guard import guard
        from vulnclaw.dag.context import DAGContext
        from vulnclaw.dag.executor import execute_deep_exploit_node
        from vulnclaw.dag.graph import DAGNode, NodeType

        monkeypatch.setattr(_http_settings, "allowed_scope", "")
        # 即使 DANGEROUS_MODE=allow，合规模式仍是硬上限（danger_guard 的既有语义）
        monkeypatch.setattr(guard, "_compliance", True)
        monkeypatch.setattr(guard, "_mode", "allow")

        ctx = DAGContext()
        await ctx.update("verified_findings", [{
            "finding_id": "f-1", "type": "sqli", "severity": "critical",
            "url": "https://www.example.com/page?id=1", "parameter": "id",
        }])
        node = DAGNode(
            node_id="n-deep", node_type=NodeType.EXPLOIT_DEEP,
            name="深度利用", target="https://www.example.com/",
            params={"dangerous": True, "max_chains": 1},
        )
        res = await execute_deep_exploit_node(node, ctx)

        assert res["stats"]["dangerous_requested"] is True   # 申请被记录
        assert res["stats"]["dangerous_mode"] is False       # 但没被授予
        assert res["results"] == []                          # exploit_chain 闸门拒绝 ⇒ 零利用


# ============================================================
# 4. 提交端 scope 预检
# ============================================================
class TestDistributedRunnerPreflight:

    @pytest.mark.asyncio
    async def test_distributed_runner_refuses_out_of_scope_submit(self, monkeypatch):
        from vulnclaw.runners.distributed_runner import run_distributed_scan

        monkeypatch.setattr(_http_settings, "allowed_scope", "example.com")

        class _Tripwire:
            def __init__(self, *a, **k):
                raise AssertionError("越界目标不应走到构造 Master / 提交任务")

        monkeypatch.setattr("vulnclaw.distributed.master.DistributedMaster", _Tripwire)

        args = SimpleNamespace(
            target="https://evil.net/", redis_url="redis://localhost:6379/0")
        assert await run_distributed_scan(args) == 2

    @pytest.mark.asyncio
    async def test_distributed_runner_submits_in_scope_target(self, monkeypatch):
        """负控：in-scope 目标照旧提交三类任务（默认分布式用法不受影响）。"""
        import vulnclaw.core.utils as core_utils
        import vulnclaw.modules.recon as recon_mod
        from vulnclaw.distributed import master as master_mod
        from vulnclaw.runners.distributed_runner import run_distributed_scan

        monkeypatch.setattr(_http_settings, "allowed_scope", "example.com")
        monkeypatch.setattr(_http_settings, "compliant", False)

        async def _fake_subs(domain, compliant=True, **kw):
            # 不再硬编码 compliant=False：跟随平台开关
            assert compliant is False
            return [f"s{i}.example.com" for i in range(60)]

        monkeypatch.setattr(recon_mod, "get_subdomains_async", _fake_subs)

        async def _fake_session(*a, **k):
            return object()

        async def _fake_close(*a, **k):
            return None

        monkeypatch.setattr(core_utils, "get_shared_session", _fake_session)
        monkeypatch.setattr(core_utils, "close_shared_session", _fake_close)

        seen = {}

        class _FakeMaster:
            def __init__(self, *a, **k):
                seen["init"] = True

            async def submit_batch(self, tasks):
                seen["tasks"] = tasks
                return [t["task_id"] for t in tasks]

            async def get_result(self, tid, timeout=600):
                return {"status": "success"}

        monkeypatch.setattr(master_mod, "DistributedMaster", _FakeMaster)

        args = SimpleNamespace(
            target="https://www.example.com/", redis_url="redis://localhost:6379/0")
        assert await run_distributed_scan(args) == 0
        assert len(seen["tasks"]) == 3
        assert all(t["target"] == "https://www.example.com/" for t in seen["tasks"])
        # 投递方不得夹带 dangerous 提权位
        assert all("dangerous" not in t["params"] for t in seen["tasks"])


# ============================================================
# 5. 任务 HMAC：配置则 fail-closed，未配置不破坏单机默认用法
# ============================================================
class TestTaskHmac:

    def test_sign_verify_roundtrip_and_tamper(self, monkeypatch):
        from vulnclaw.distributed import (
            TASK_HMAC_ENV, sign_task, verify_task_signature, warn_unsigned_transport,
        )

        monkeypatch.delenv(TASK_HMAC_ENV, raising=False)
        plain = {"task_id": "t1", "type": "subgraph"}
        # 未配置 key ⇒ 不写签名、验签恒过、**且显式告警**（不静默、也不阻断）
        assert sign_task(dict(plain)) == plain
        assert verify_task_signature(plain) is True
        assert warn_unsigned_transport("test-unit") is False

        monkeypatch.setenv(TASK_HMAC_ENV, "s3cr3t")
        assert warn_unsigned_transport("test-unit") is True
        signed = sign_task(dict(plain))
        assert signed["signature"], "配置 key 后投递方必须签名"
        assert verify_task_signature(signed) is True

        tampered = dict(signed)
        tampered["target"] = "http://evil.net"
        assert verify_task_signature(tampered) is False
        assert verify_task_signature(plain) is False           # 完全没签名
        assert verify_task_signature("not-a-dict") is False

    def test_envelope_fatal_errors_separates_advisory(self):
        from vulnclaw.distributed import envelope_fatal_errors

        # 负控：只有前向兼容告警 ⇒ 无致命错误
        assert envelope_fatal_errors(
            "task", {"task_id": "t", "type": "scan", "future_field": 1}) == []
        assert envelope_fatal_errors("task", {"task_id": "t", "future": 1}) == ["missing:type"]
        assert envelope_fatal_errors("task", "not-a-dict") == ["envelope_not_dict: str"]
        assert envelope_fatal_errors(
            "task", {"task_id": "t", "type": "scan"}, version="0.9")[0].startswith(
                "version_mismatch")

    def test_task_scope_violations(self, monkeypatch):
        from vulnclaw.distributed import task_scope_violations

        monkeypatch.setattr(_http_settings, "allowed_scope", "example.com")
        assert task_scope_violations(
            {"task_id": "t", "target": "https://evil.net/"}) == [
                "out_of_scope:target=https://evil.net/"]
        assert task_scope_violations(
            {"task_id": "t", "target": "https://a.example.com/"}) == []
        # 裸域名（无 scheme）也要能判定
        assert task_scope_violations(
            {"task_id": "t", "params": {"domain": "evil.net"}}) == [
                "out_of_scope:params.domain=evil.net"]
        # 负控：未配置 scope ⇒ 恒不越界
        monkeypatch.setattr(_http_settings, "allowed_scope", "")
        assert task_scope_violations(
            {"task_id": "t", "target": "https://evil.net/"}) == []


# ============================================================
# 6. 部署清单：签名 key 走 Secret 注入
# ============================================================
class TestDeployManifests:

    @pytest.mark.parametrize("name", ["master.yaml", "worker.yaml"])
    def test_k8s_manifest_injects_hmac_from_secret(self, name):
        import yaml

        path = os.path.join(_ROOT, "deploy", "k8s", name)
        with open(path, encoding="utf-8") as f:
            docs = [d for d in yaml.safe_load_all(f) if d]
        dep = [d for d in docs if d.get("kind") == "Deployment"][0]
        container = dep["spec"]["template"]["spec"]["containers"][0]
        env = {e["name"]: e for e in container.get("env", [])}
        assert "DISTRIBUTED_TASK_HMAC_KEY" in env, f"{name} 未注入任务签名 key"
        ref = env["DISTRIBUTED_TASK_HMAC_KEY"]["valueFrom"]["secretKeyRef"]
        assert ref["name"] == "vulnclaw-secrets"
        assert ref["key"] == "DISTRIBUTED_TASK_HMAC_KEY"
        # 无 key 时不能阻塞 Pod 启动（单机 / 可信网络默认用法）
        assert ref.get("optional") is True

    @pytest.mark.parametrize("name", ["master.yaml", "worker.yaml"])
    def test_helm_template_injects_hmac_from_existing_secret(self, name):
        path = os.path.join(
            _ROOT, "deploy", "helm", "vulnclaw", "templates", name)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        assert "DISTRIBUTED_TASK_HMAC_KEY" in text
        assert "existingSecret" in text
        assert "optional: true" in text
