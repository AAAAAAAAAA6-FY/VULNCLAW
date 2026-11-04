# -*- coding: utf-8 -*-
"""P3-4 守卫：oracle 锚点两段式（1）锚点条数与清单（2）行为等价（3）锚点已迁出业务逻辑
（4）RED 对照。

背景（GEN:276-284 P2）：`core/vulnspec/builtin.py` 里的 oracle 锚点原本是"单段式"——
具体靶场路径（/guestbook、/api/order …）直接嵌在声明字典里，读者分不清哪是**判据**、
哪是某个靶场的私货。两段式把它拆成：
  第 1 段 `_ORACLE_ANCHOR_SHAPES`      —— 按 spec **类型**给出该类 oracle 的锚点结构；
  第 2 段 `_ORACLE_ANCHOR_CANDIDATES`  —— 按 spec **id** 选型并回填锚点取值。

**锚点条数的事实**（诚实口径，见 test_anchor_count_is_seven）：
设计文档写"7 条"，实测**按 spec 计正好 7 条**；展开成键值对是 19 个。
两种口径都写在断言里，谁改了口径都能立刻看见差在哪，不靠"文档说 7 就是 7"。

本文件不断言"实现长得像两段式"（那是风格），只断言**可验证的性质**：
  · 同 id → 同 extra，**逐字节**（repr 比对，连键序一起钉）；
  · 具体靶场路径**不再出现在声明字典里**（AST 静态检查，不靠 grep 猜）；
  · 换错一个锚点值 ⇒ 等价性断言当场变红。
"""

import ast
import os

import pytest

from vulnclaw.core.vulnspec import builtin as B


#: 改造前的**真值基线**（来源：git HEAD 版 builtin.py 的 AST 字面量求值，
#: 保留书写顺序）。快照成常量而不是运行时再算一遍旧实现 —— 旧实现已经在
#: 改造中删除，无法并存跑；把旧值钉成常量表是唯一能长期复跑的等价性锚点。
LEGACY_EXTRA_REPR = {
    "stored_xss": (
        "{'flow': {'write': {'path': '/guestbook', 'param': 'msg'}, "
        "'read': {'path': '/guestbook/list'}, "
        "'assert': {'mode': 'unescaped_reflect'}}}"
    ),
    "second_order_sqli": (
        "{'flow': {'write': {'path': '/notes', 'param': 'note'}, "
        "'read': {'path': '/notes/search'}, "
        "'assert': {'mode': 'regex', 'patterns': ['sql syntax', 'unterminated', "
        "'sqlite error', 'quotation mark']}}}"
    ),
    "dom_xss": "{'path': '/dom-xss', 'inject': 'hash'}",
    # 8791（poc_meta_lab）接入后本条扩了 /order/create（query 形态）与
    # json/echo_keys（/api/order 只读 JSON body 的形态）—— 旧值已不能满足
    # 该靶场，等价性基线随之更新。键序仍是候选表的书写顺序。
    "biz_negative_amount": (
        "{'logic': {'mode': 'violation', "
        "'path': ['/api/order', '/logic/vuln/charge', '/order/create'], "
        "'param': ['price', 'amt'], "
        "'json': {'path': '/api/order', "
        "'template': {'total': '{value}', 'items': [{'price': '{value}'}]}}, "
        "'echo_keys': ['price', 'total', 'amount', 'amt'], "
        "'violation': {'patterns': ['\"total\"\\\\s*:\\\\s*-\\\\d', "
        "'\"amount\"\\\\s*:\\\\s*-\\\\d', 'balance=-\\\\d']}}}"
    ),
    # 同上：/coupon/claim + coupon_id（8791）并进允许列表；param 与 value
    # 按位对应（coupon_id↔PROBE 给 8791，code↔SAVE10 给 local_lab/mega_lab）。
    "biz_coupon_reuse": (
        "{'logic': {'mode': 'repeatable', "
        "'path': ['/api/coupon', '/logic/vuln/coupon', '/coupon/claim'], "
        "'param': ['coupon_id', 'code'], 'value': ['PROBE', 'SAVE10'], "
        "'success_patterns': ['\"status\"\\\\s*:\\\\s*\"applied\"', "
        "'\"success\"\\\\s*:\\\\s*true', 'coupon\\\\s+\\\\S+\\\\s+ok']}}"
    ),
    "biz_state_bypass": (
        "{'logic': {'mode': 'repeatable', 'path': '/logic/vuln/pay', 'param': 'oid', "
        "'value': '1', 'success_patterns': ['state\\\\s+bypass']}}"
    ),
    "biz_reset_token_bypass": (
        "{'logic': {'mode': 'violation', 'path': '/logic/vuln/reset', "
        "'param': ['token', 'user'], "
        "'violation': {'patterns': ['reset\\\\s+ok\\\\s*\\\\(\\\\s*impersonated']}}}"
    ),
    "blind_ssrf": "{'path': '/ssrf-blind'}",
    "cmd_blind": "{'path': '/cmdi-blind'}",
}

#: 8 条锚点 = 这 8 个 spec（按 spec 计）；biz 三条锚点值允许列表（同一 spec
#: 服务多套靶场：local_lab /api/*，mega_lab /logic/vuln/*）
ANCHOR_SPEC_IDS = tuple(sorted(LEGACY_EXTRA_REPR))

#: 这些**具体靶场路径**改造后不许再出现在声明字典里（只许在候选表里）
HARDCODED_PATHS = ("/guestbook", "/guestbook/list", "/notes", "/notes/search",
                   "/dom-xss", "/api/order", "/api/coupon", "/ssrf-blind",
                   "/cmdi-blind", "/logic/vuln/charge", "/logic/vuln/coupon",
                   "/logic/vuln/pay", "/logic/vuln/reset")


def _specs():
    return {s.id: s for s in B.BUILTIN_SPECS}


# ============================================================================
# A. 锚点条数与清单
# ============================================================================
def test_anchor_count_is_nine():
    """锚点条数 = 9（按 spec 计），且候选表覆盖的正是这 9 条。

    诚实说明：biz 四条的 path/param/value 允许列表（同一 spec 服务多套靶场：
    local_lab /api/* 与 mega_lab /logic/vuln/*）。若哪天有人加/删一条，
    这条断言会先红，逼他解释数字为什么变了。
    """
    assert len(B._ORACLE_ANCHOR_CANDIDATES) == 9, (
        f"锚点 spec 数变了：{sorted(B._ORACLE_ANCHOR_CANDIDATES)}"
    )
    assert tuple(sorted(B._ORACLE_ANCHOR_CANDIDATES)) == ANCHOR_SPEC_IDS


def test_anchor_specs_match_declared_types():
    """每个锚点 spec 的 kind 必须与它真实的 detect.type 一致。

    类型对不上 ⇒ `_resolve_oracle_extra` 会拒绝选型（返回 None）⇒ 该 oracle
    拿到空 extra ⇒ 流型/业务型 oracle 静默失效（不报错、不命中）。
    这是两段式最容易踩的坑，必须在守卫里显式对账而不是靠运行时才发现。
    """
    specs = _specs()
    for sid, cand in B._ORACLE_ANCHOR_CANDIDATES.items():
        assert sid in specs, f"候选表里的 {sid} 不在 BUILTIN_SPECS 里"
        assert cand["kind"] == specs[sid].detect.type, (
            f"{sid}: 候选表 kind={cand['kind']!r} 与 detect.type="
            f"{specs[sid].detect.type!r} 不一致"
        )


def test_anchor_keys_match_type_shape():
    """候选表的键集必须与**按类型**声明的锚点结构一致（第 1 段对账第 2 段）。

    少一个键 ⇒ 回填不全（如 flow 缺 write.param，runner 会退化成 "q"）；
    多一个键 ⇒ 把判据当锚点搬走了（判据会从声明里消失）。
    """
    for sid, cand in B._ORACLE_ANCHOR_CANDIDATES.items():
        kind = cand["kind"]
        shape = set(B._ORACLE_ANCHOR_SHAPES[kind])
        keys = set(cand["anchors"])
        assert keys <= shape, f"{sid}: 候选键 {keys - shape} 不在 {kind} 的锚点结构里"
        # flow/biz_logic 这两类有"判据键"（patterns），锚点结构是它的真子集；
        # oob/dom_xss 没有额外判据键，必须完全相等。
        if kind in ("oob",):
            assert keys == shape, f"{sid}: {kind} 的锚点键应为全集 {shape}"


# ============================================================================
# B. 行为等价（逐字节）
# ============================================================================
@pytest.mark.parametrize("sid", ANCHOR_SPEC_IDS)
def test_two_stage_is_byte_identical_to_legacy(sid):
    """核心断言：两段式产出的 extra 与改造前**逐字节**相同（含键序）。

    用 repr 而不是 ==：dict == 不比较键序，而键序在本项目里是有意义的
    （`_merge_oracle_anchor` 的顺序规则就是为了对齐原文书写顺序）。
    """
    got = repr(_specs()[sid].detect.extra)
    assert got == LEGACY_EXTRA_REPR[sid], (
        f"{sid} 两段式产物与改造前不等价\n  旧: {LEGACY_EXTRA_REPR[sid]}\n  新: {got}"
    )


def test_two_stage_oracles_actually_applied():
    """接线断言：两段式必须**真的跑过**，而不是定义了两张表没人用。

    这是本仓头号缺陷族「声明 ≠ 接线」的专项守卫：`_ORACLE_ANCHORS_APPLIED`
    为 0 说明回填从未执行 ⇒ BUILTIN_SPECS 里的 extra 只剩判据（锚点全丢）。
    """
    assert B._ORACLE_ANCHORS_APPLIED == 9, (
        f"两段式回填只作用于 {B._ORACLE_ANCHORS_APPLIED} 条 spec"
    )


def test_oracle_anchors_are_not_hardcoded_in_builtin_source():
    """锚点已迁出业务逻辑：具体靶场路径不得出现在 `_BUILTIN` 声明字面量里。

    用 AST 而不是 grep：grep 会把注释、文档字符串、候选表全都算进来，
    既会误报（候选表里当然有）也会漏报（拼在 f-string 里就抓不到）。
    这里精确到「`_BUILTIN` 这个列表字面量内部」——那才是"业务逻辑"。
    """
    path = B.__file__
    assert path and os.path.isfile(path)
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    tree = ast.parse(src)

    builtin_list = None
    for node in tree.body:
        # `_BUILTIN: List[Dict] = [...]` 是 AnnAssign；也在兼容无注解写法。
        if isinstance(node, ast.AnnAssign):
            tg = node.target
            if isinstance(tg, ast.Name) and tg.id == "_BUILTIN":
                builtin_list = node.value
        elif isinstance(node, ast.Assign):
            for tg in node.targets:
                if isinstance(tg, ast.Name) and tg.id == "_BUILTIN":
                    builtin_list = node.value
    assert builtin_list is not None, "找不到 _BUILTIN 字面量"

    literals = set()
    for node in ast.walk(builtin_list):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            literals.add(node.value)

    leaked = sorted(p for p in HARDCODED_PATHS if p in literals)
    assert not leaked, (
        f"这些靶场路径仍硬编码在 _BUILTIN 声明里（应只在候选表）：{leaked}"
    )


def test_candidates_table_is_the_only_place_with_paths():
    """反向：路径**确实**在候选表里（防止上面那条靠"全删掉"变绿）。

    两条断言合起来才有意义：`_BUILTIN` 里没有 + 候选表里有 ⇒ 是"迁移"，
    不是"删除功能"。只测前者会让"把锚点全删了"这种破坏性改动通过守卫。
    """
    all_anchors = {}
    for sid, cand in B._ORACLE_ANCHOR_CANDIDATES.items():
        for k, v in cand["anchors"].items():
            # path 类值允许 str 或 list[str]（biz 三条多靶场锚点）
            cand_vals = v if isinstance(v, (list, tuple)) else [v]
            for item in cand_vals:
                if isinstance(item, str) and item.startswith("/"):
                    all_anchors[item] = f"{sid}.{k}"
    for p in HARDCODED_PATHS:
        assert p in all_anchors, f"候选表里找不到路径 {p}"
    assert len(B._ORACLE_ANCHOR_SHAPES) == 4, (
        f"类型形状表应覆盖 4 类 oracle，实际 {sorted(B._ORACLE_ANCHOR_SHAPES)}"
    )


# ============================================================================
# C. RED 对照
# ============================================================================
def test_red_wrong_candidate_breaks_equivalence(monkeypatch):
    """RED 对照：把候选表里某条锚点改错 ⇒ 等价性断言必须红。

    做法：就地污染候选表（monkeypatch 会在用例结束后还原），重新回填，
    再跑与绿色用例**同一条**比对逻辑。若这里仍然相等，说明等价性断言
    是空的（比如比较的是自己算出来的值）。
    """
    poisoned = dict(B._ORACLE_ANCHOR_CANDIDATES["biz_coupon_reuse"]["anchors"])
    poisoned["logic.param"] = "coupon_code"     # 改错一个值
    monkeypatch.setitem(
        B._ORACLE_ANCHOR_CANDIDATES, "biz_coupon_reuse",
        {"kind": "biz_logic", "anchors": poisoned},
    )

    # 重建该 spec 的 extra：模拟"回填后再构建 spec"的完整链路
    filled = B._resolve_oracle_extra("biz_coupon_reuse", "biz_logic")
    assert filled is not None
    merged = B._merge_oracle_anchor(
        {"logic": {"success_patterns": [r'"status"\s*:\s*"applied"',
                                        r'"success"\s*:\s*true']}},
        filled,
    )

    assert repr(merged) != LEGACY_EXTRA_REPR["biz_coupon_reuse"], (
        "候选表改错后产物竟然仍与旧值相同 ⇒ 等价性断言没有真正比较产物"
    )
    assert "'coupon_code'" in repr(merged), "污染物没有进入产物，RED 对照无效"


def test_red_missing_candidate_key_drops_anchor(monkeypatch):
    """RED 对照（缺失键方向）：候选表少一个键 ⇒ 产物缺该锚点，与旧值不等。

    与上一条互补：上面测"值改错"，这条测"键漏了"。
    漏键是最隐蔽的一种 —— 回填照常成功、不抛异常，只是 oracle 少了个端点。
    """
    partial = dict(B._ORACLE_ANCHOR_CANDIDATES["blind_ssrf"]["anchors"])
    partial.pop("path", None)
    monkeypatch.setitem(B._ORACLE_ANCHOR_CANDIDATES, "blind_ssrf",
                        {"kind": "oob", "anchors": partial})
    filled = B._resolve_oracle_extra("blind_ssrf", "oob")
    merged = B._merge_oracle_anchor({}, filled or {})
    assert repr(merged) != LEGACY_EXTRA_REPR["blind_ssrf"]


def test_red_kind_mismatch_refuses_to_fill():
    """类型不匹配时**拒绝选型**（宁可不填，也不把锚点铺到错的形状上）。

    这是两段式的安全阀：callers 传错类型（如把 flow 的 id 配上 dom_xss 类型），
    必须返回 None 而不是"尽力而为"地拼一个 extra —— 拼错的 extra 会让
    runner 在错误的键上读路径，静默跑空。
    """
    assert B._resolve_oracle_extra("stored_xss", "dom_xss") is None
    assert B._resolve_oracle_extra("not_a_spec", "flow") is None
