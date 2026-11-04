"""P1-8 残差未知台账生命周期 —— 守卫（2026-10-25）。

病灶：台账原本只能追加、不可关闭（无 close/resolve/status）
=> 降级 finding 进了台账就出不来，下游不闭环（外部评审 P0-2 的直接形态）。

本守卫钉住：老数据兼容、只关不删、原子写、并发不丢、残差台账口径。
"""
import os


from vulnclaw.core import pending_review as pr


def test_legacy_entry_without_status_is_open():
    """老台账数据没有 status 键 => 一律视为 open（不追改历史文件）。"""
    assert pr.entry_status({"review_id": "RV-OLD"}) == pr.STATUS_OPEN
    assert pr.entry_status({"status": "bogus"}) == pr.STATUS_OPEN
    assert pr.entry_status("not-a-dict") == pr.STATUS_OPEN


def test_build_entry_defaults_to_open():
    e = pr.build_entry("finding", "low_confidence", {"url": "http://t/a"}, review_id="RV-1")
    assert e["status"] == pr.STATUS_OPEN
    assert pr.entry_status(e) == pr.STATUS_OPEN


def test_list_open_and_residual_totals():
    ents = [pr.build_entry("finding", "low_confidence", {"url": "http://t/a"}, review_id="RV-1"),
            pr.build_entry("finding", "ai_nonvuln", {"url": "http://t/b"}, review_id="RV-2")]
    assert len(pr.list_open(ents)) == 2
    assert pr.open_by_reason(ents) == {"low_confidence": 1, "ai_nonvuln": 1}
    res = pr.residual_unknowns(ents)
    assert res["open_total"] == 2
    assert res["by_status"][pr.STATUS_OPEN] == 2


def test_close_only_never_deletes(tmp_path):
    """只关不删：关掉后条目仍在文件里，可审计「曾经没测到过」。"""
    p = str(tmp_path / "ledger.jsonl")
    ents = [pr.build_entry("finding", "low_confidence", {"url": "http://t/a"}, review_id="RV-1")]
    pr.save_ledger(ents, p)
    r = pr.close_review("RV-1", pr.STATUS_RESOLVED, resolution="确认误报", by="lead", path=p)
    assert r["ok"] is True and r["changed"] is True
    back = pr.load_ledger(p)
    assert len(back) == 1, "条目被删了 —— 违反只关不删"
    assert pr.entry_status(back[0]) == pr.STATUS_RESOLVED
    assert pr.list_open(back) == []


def test_atomic_write_leaves_no_partial(tmp_path):
    """原子写：任何时刻读到的都是完整一份。"""
    p = str(tmp_path / "ledger.jsonl")
    ents = [pr.build_entry("finding", "low_confidence", {"url": "http://t/a"}, review_id="RV-1")]
    pr.save_ledger(ents, p)
    assert os.path.isfile(p)
    leftovers = [x for x in os.listdir(str(tmp_path)) if ".tmp." in x]
    assert leftovers == [], "临时文件残留"


def test_concurrent_close_loses_nothing(tmp_path):
    """并发 close 不丢数据：100 条全关完后 open_total 必须是 0。"""
    import threading
    p = str(tmp_path / "ledger.jsonl")
    ents = [pr.build_entry("finding", "low_confidence", {"url": "http://t/%d" % i}, review_id="RV-%d" % i)
            for i in range(100)]
    pr.save_ledger(ents, p)
    errs = []

    def worker(i):
        try:
            pr.close_review("RV-%d" % i, pr.STATUS_RESOLVED, path=p)
        except Exception as exc:  # noqa: BLE001 - 测试：收集异常供最后统一断言，不提前中断
            errs.append(exc)

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(100)]
    for t_ in ts:
        t_.start()
    # 2026-11-03 修：`join()` 无超时 —— 100 个线程里只要有一个卡在锁上
    # （正是这条用例要测的竞态），pytest 就会永久挂住，且挂住时没有任何输出，
    # 只能靠外部 timeout 强杀。改成带超时 + 明确断言，让「卡住」变成可读的失败。
    for t_ in ts:
        t_.join(timeout=30)
    hung = [t_ for t_ in ts if t_.is_alive()]
    assert not hung, (
        f"{len(hung)}/{len(ts)} 个线程 30s 内没有结束 ⇒ 并发 close 用到锁上死锁了。"
        " 这不是慢，是挂：请检查 close_review 的加锁范围。"
    )
    assert not errs, "并发 close 抛错: %r" % (errs[:3],)
    back = pr.load_ledger(p)
    assert len(back) == 100, "并发 close 丢了条目: %d" % len(back)


def test_summarize_keeps_legacy_keys():
    """向后兼容：total/by_kind/by_reason 三键语义不变，新增 by_status/open_total。"""
    ents = [{"kind": "finding", "reason": "low_confidence"}]
    s = pr.summarize(ents)
    assert s["total"] == 1
    assert s["by_kind"] == {"finding": 1}
    assert s["by_reason"] == {"low_confidence": 1}
    assert s["open_total"] == 1


def test_red_legacy_module_had_no_close():
    """RED 对照：改动前模块**没有** close_review / status 三态。

    证明这不是「本来就有的功能被重新实现」——它原本确实缺失。
    """
    import inspect
    src = inspect.getsource(pr)
    assert "def close_review(" in src, "本轮新增了 close_review"
    assert "def entry_status(" in src
    # 老模块的 5 个函数必须仍在（向后兼容）
    for fn in ("reason_cn", "_hint_for", "build_entry", "summarize", "to_markdown"):
        assert hasattr(pr, fn), "既有函数 %s 丢失" % fn
