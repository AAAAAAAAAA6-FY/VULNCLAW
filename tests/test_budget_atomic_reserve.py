"""P1-7 原子预算预留 —— 守卫（2026-10-25）。

病灶：预算是「事后看剩余」，多个执行器并发时互相踩 ⇒ 任务被掐时说不清是谁超支。
修法：**入队时原子扣减**，四本账恒等式 Σreserved == Σsettled + Σreleased。

本守卫钉住：
  1. 恒等式在任何操作序列后都成立（机械断言）
  2. 预算不足 ⇒ 任务**不入队**，且不产生半扣的账
  3. 完成 ⇒ 转入 settled；未跑完 ⇒ 全额 release
  4. 默认关闭时**行为零变化**（不传 budget_reserve）
  5. RED 对照：改动前队列根本没有预算概念
"""

import pytest

from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue


def _ident_ok(q):
    """四本账恒等式：累计预留 == 已结算 + 已释放。

    注意口径：**不能**用「当前 reserved」比 —— 那是尚未结账的部分。
    每一笔预留的钱最终只有两个去处：结算（settled）或释放（released）。
    """
    s = q.budget_snapshot()
    assert abs(s["reserved_ever"]
               - (s["reserved"] + s["settled"] + s["released"])) < 1e-6, s
    return True


@pytest.mark.asyncio
async def test_identity_holds_after_operations():
    """入队/完成/释放混着来，恒等式必须始终成立。"""
    q = SmartTaskQueue(budget_reserve=100.0)
    ids = []
    for i in range(5):
        tid = await q.add_task({"url": "http://t/%d" % i, "estimated_cost": 10.0}, priority=5)
        if tid:
            ids.append(tid)
        _ident_ok(q)
    for tid in ids[:3]:
        await q.complete_task(tid, success=True)
        _ident_ok(q)
    for tid in ids[3:]:
        await q.budget_release(tid)
        _ident_ok(q)
    s = q.budget_snapshot()
    assert s["reserved"] == 0.0
    assert s["settled"] == 30.0
    assert s["released"] == 20.0
    assert s["identity_ok"] is True


@pytest.mark.asyncio
async def test_insufficient_budget_rejects_without_partial_deduct():
    """预算不足 ⇒ 不入队，且**不产生半扣的账**。"""
    q = SmartTaskQueue(budget_reserve=15.0)
    ok = await q.add_task({"url": "http://t/a", "estimated_cost": 10.0})
    assert ok, "第一个任务应当入队"
    _ident_ok(q)
    no = await q.add_task({"url": "http://t/b", "estimated_cost": 10.0})
    assert no == "", "预算不足的任务必须被拒（返回空 id）"
    _ident_ok(q)
    s = q.budget_snapshot()
    assert s["reserved"] == 10.0, s
    assert s["settled"] == 0.0
    assert s["released"] == 0.0


@pytest.mark.asyncio
async def test_release_returns_budget():
    """释放后可用预算必须回来（否则预算会单向流失）。"""
    q = SmartTaskQueue(budget_reserve=100.0)
    tid = await q.add_task({"url": "http://t/a", "estimated_cost": 40.0})
    assert q.budget_available() == 60.0, q.budget_snapshot()
    await q.budget_release(tid)
    assert q.budget_available() == 100.0, q.budget_snapshot()
    _ident_ok(q)


@pytest.mark.asyncio
async def test_release_all_clears_pending():
    """清扫：所有未结算预留一次释放完。"""
    q = SmartTaskQueue(budget_reserve=100.0)
    for i in range(3):
        await q.add_task({"url": "http://t/%d" % i, "estimated_cost": 10.0})
    freed = await q.budget_release_all()
    assert freed == 30.0, freed
    assert q.budget_snapshot()["reserved"] == 0.0
    _ident_ok(q)


@pytest.mark.asyncio
async def test_default_off_behavior_unchanged():
    """默认不传 budget_reserve ⇒ 既有行为零变化（无预算概念，不拒绝任何任务）。"""
    q = SmartTaskQueue()
    assert q.budget_enabled is False
    tid = await q.add_task({"url": "http://t/a", "estimated_cost": 999999.0})
    assert tid, "未启用预算时不应拒任务"
    s = q.budget_snapshot()
    assert s["enabled"] is False


def test_red_queue_had_no_budget_concept():
    """RED 对照：改动前队列没有预算预留概念（四本账都不存在）。"""
    import inspect
    from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
    src = inspect.getsource(SmartTaskQueue)
    for name in ("budget_reserve", "budget_settle", "budget_release", "budget_snapshot"):
        assert ("def %s(" % name) in src, name
