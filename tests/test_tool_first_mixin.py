# -*- coding: utf-8 -*-
"""tests/test_tool_first_mixin.py —— 「工具优先」混入的通用守卫。

为什么要有通用守卫：每接一个新引擎都有三种可能的抄错——
  ① 忘了声明切片（`nuclei_template_substrings` 为空）⇒ 三态永远命中全集，
     一个引擎会把别的引擎的结论也报出来（跨引擎串味）；
  ② 声明了切片但没在 scan() 里调 `_tool_first`（接入假动作）；
  ③ 把 `None`（工具没跑）当 `[]`（工具跑过干净）⇒ 静默漏报。

这三条都在本文件里用**注册表遍历 + 行为断言**钉住：以后新接引擎自动被覆盖，
不需要再手工给每个引擎补测试。
"""
import asyncio
import inspect

from vulnclaw.core import tool_hit_index as ix
from vulnclaw.core.tool_judges import ToolFirstExposureMixin
from vulnclaw.engines import ENGINE_REGISTRY


def _mixin_engines():
    return {n: c for n, c in ENGINE_REGISTRY.items() if issubclass(c, ToolFirstExposureMixin)}


def test_mixin_is_actually_used():
    """混入如果没人继承，说明接入工作退回去了。"""
    assert _mixin_engines(), "没有任何引擎接入 ToolFirstExposureMixin"


def test_every_mixin_engine_declares_a_slice():
    for name, cls in _mixin_engines().items():
        assert cls.nuclei_template_substrings or cls.nuclei_template_ids, (
            "%s 声明了 mixin 却没声明 nuclei_template_substrings ⇒ 切片命中全集，会串味" % name)
        assert all(str(s).strip() for s in cls.nuclei_template_substrings), name
        assert all(str(s).strip() for s in cls.nuclei_template_ids), name
        assert cls.nuclei_slice_name, "%s 未声明 nuclei_slice_name（排障日志无法定位）" % name


def test_every_mixin_engine_calls_tool_first_in_scan():
    """接入不能只是继承：scan() 里必须真的调用 _tool_first。

    **读文件而不是 inspect.getsource**：全量套件里曾出现本用例顺序相关失败
    （隔离跑即绿）—— 说明有别的用例泄漏地改写了类对象的 scan（bare setattr，
    非 monkeypatch）。AST 守卫要看的是**磁盘上的实现**，被替换的运行时对象不该影响它。
    """
    import pathlib
    import re as _re
    for name, cls in _mixin_engines().items():
        path = pathlib.Path(inspect.getsourcefile(cls))
        src = path.read_text(encoding="utf-8")
        # 取该类自己的块（到下一个顶层 class 或多行注释边界为止）
        head = _re.search(r"^class %s\b" % _re.escape(cls.__name__), src, _re.M)
        assert head, "%s 在 %s 里找不到类定义" % (name, path)
        tail = src[head.start():]
        nxt = _re.search(r"^class \w+", tail[1:], _re.M)
        body = tail[: nxt.start() + 1] if nxt else tail
        assert "_tool_first(" in body, (
            "%s 继承了 mixin 但 scan() 没调用 _tool_first ⇒ 工具优先形同虚设" % name)


def _sample_template(cls):
    """该引擎用来切片的一个样板 template id：(喂进索引的 id, 期望回读的 id)。

    引擎可以用两种方式声明切片：**精确 id**（`nuclei_template_ids`，推荐）或**子串**
    （`nuclei_template_substrings`）。守卫不能假定只有子串 —— 2026-11-19 的 nacos
    接线用的就是精确 id，假定子串会让守卫自己 IndexError（守卫坏了比没守卫更糟）。
    同时把契约加强：两种都没声明的引擎不许接入（那等于匹配任何命中）。
    """
    ids = tuple(getattr(cls, "nuclei_template_ids", ()) or ())
    subs = tuple(getattr(cls, "nuclei_template_substrings", ()) or ())
    assert ids or subs, (
        "%s 既没声明 nuclei_template_ids 也没声明 nuclei_template_substrings："
        "工具优先会把它无关的命中当成自己的结论" % cls.__name__)
    if ids:
        return str(ids[0]), str(ids[0])
    return str(subs[0]) + "-exposure", str(subs[0]) + "-exposure"


def test_three_state_contract_holds_for_every_engine():
    """对每个 mixin 引擎跑一遍三态：命中/跑过干净/没跑。"""
    engines = _mixin_engines()
    try:
        for name, cls in engines.items():
            inst = cls()
            target = "http://h:9"
            slice_sub, slice_expect = _sample_template(cls)

            # ① 没跑 ⇒ None（调用方走兜底）
            ix.reset()
            assert inst._tool_first(target) is None, name

            # ② 跑过且无命中 ⇒ []（调用方闭嘴）—— 必须带上该引擎声明的必需切片，
            # 否则就是「跑过但没覆盖我这一类」，语义是 None（兜底），不是 []。
            ix.record_hits("nuclei", target, [], slices=cls.nuclei_required_slices)
            assert inst._tool_first(target) == [], name

            # ③ 命中本切片 ⇒ 带 judged_by 的 finding
            ix.record_hits("nuclei", target, [
                {"template": slice_sub, "severity": "high",
                 "info": "x", "matched": target + "/x", "url": target},
            ], slices=cls.nuclei_required_slices)
            hit = inst._tool_first(target)
            assert hit and hit[0]["judged_by"] == "tool:nuclei", (name, hit)
            assert hit[0]["template_id"] == slice_expect, (name, hit)
    finally:
        ix.reset()


def test_uncovered_slice_falls_back_instead_of_claiming_clean():
    """工具跑过但**没请求过**该引擎需要的切片 ⇒ 必须 None（兜底），不能 []（冒充干净）。

    这是本套设计最容易写错、代价最大的一条：recon 的 nuclei 只跑 critical,high，
    而暴露面板模板多是 medium/low/info。若这里返回 []，引擎就会闭嘴 ⇒ 静默漏报。
    """
    engines = _mixin_engines()
    assert engines, "没有 mixin 引擎"
    try:
        for name, cls in engines.items():
            inst = cls()
            target = "http://h:11"
            ix.reset()
            # 跑过，但只请求了「别的」切片
            ix.record_hits("nuclei", target, [], slices=("http/cves",))
            assert inst._tool_first(target) is None, (
                "%s 在切片未覆盖时返回了非 None ⇒ 会把「没覆盖」当成「干净」" % name)
    finally:
        ix.reset()


def test_slice_filter_does_not_leak_across_engines():
    """一个引擎的切片命中，不得让另一个引擎也出声（否则就是重复报的老病）。"""
    engines = _mixin_engines()
    if len(engines) < 2:
        return
    names = list(engines)
    try:
        target = "http://h:10"
        first = engines[names[0]]
        others = [engines[n] for n in names[1:]]
        ix.record_hits("nuclei", target, [{
            "template": _sample_template(first)[0],
            "severity": "high", "info": "x", "matched": target + "/x", "url": target,
        }], slices=first.nuclei_required_slices)
        for cls in others:
            hit = cls()._tool_first(target)
            # 未命中别的引擎的切片 ⇒ 要么 []（跑过且覆盖了自己的切片），要么 None
            # （本次运行没请求自己的切片）。**不允许**出现非空结论（那才是串味）。
            assert hit in (None, []), (cls.__name__, hit)
    finally:
        ix.reset()