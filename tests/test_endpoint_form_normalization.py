# -*- coding: utf-8 -*-
"""端点形态归一家卫（2026-10-26，RUN_TO_RUN_VARIANCE 追因的收口）。

## 病灶（实测，不是推测）

修复 bandit 后仍剩 9.3% 的 run-to-run 抖动。从 ledger 按 queue_id 提取
三轮入队任务集逐项比对，定位到**端点发现层的拼写变体**：

| 轮 | 差异 |
|---|---|
| A vs B | 丢 `/deps.json`(auth_enumeration)；增 `/upload/`、`/uploads/`(file) |
| A vs C | 丢 `/deps.json`、`/files`(id)、`/`(rfi)；增 `/upload/`、`/uploads/`、`/files`(id, **xss**) |

同一 `(target, param)` 在不同轮的 **engine 归属会漂**（`/files|id` 在 空/xss 间跳），
且 `/upload` 与 `/upload/` 两种拼写轮间入选不定。

靶场实测：`/upload` 与 `/upload/` 返回**逐字节相同**的 158 字节正文
（`/uploads`、`/uploads/`、`/files`、`/files/` 同样）⇒ 同一资源被爬虫以多种
拼写各发现一次，而 `core/utils.endpoint_url` 对 str **原样返回**（不归一），
下游 `seen` 按 `(url, param)` 精确去重 ⇒ 变体被当成多个候选。

## 修法

新增 `_endpoint_norm_key()`（小写 host + 去尾斜杠 path + **query 原样**），
在 `_collect_idor_candidates` 里按归一键保留**首次出现**的形态、丢弃后续变体。
query 不归一（`?id=1` 与 `?id=2` 是不同资源，绝不能合并）。

## 本守卫钉住

1. 归一键的合并/不合并语义（尾斜杠、host 大小写合并；**query 不合并**）；
2. `_collect_idor_candidates` 真的做了归一（拼写变体不再重复出队）；
3. 归一**保序**（首次出现形态保留，不重排）；
4. 纯函数层确定性：同输入两次构造 ⇒ 候选集与指纹都相同；
5. RED 对照：去掉归一步骤 ⇒ 变体重复出现 ⇒ 守卫必须红。
"""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnclaw.ai.orchestration.phases.phases_taskgen import (  # noqa: E402
    _collect_idor_candidates,
    _endpoint_norm_key,
)
from vulnclaw.core.replay_record import fingerprint  # noqa: E402

MODULE_PATH = os.path.join(_SRC, "vulnclaw", "ai", "orchestration", "phases", "phases_taskgen.py")


def _src() -> str:
    with open(MODULE_PATH, encoding="utf-8") as fh:
        return fh.read()


# =====================================================================
# 1) 归一键语义
# =====================================================================

def test_trailing_slash_variants_share_key():
    """`/upload` 与 `/upload/` 必须同键（靶场实测两者正文逐字节相同）。"""
    assert _endpoint_norm_key("http://t/upload") == _endpoint_norm_key("http://t/upload/")
    assert _endpoint_norm_key("http://t/uploads") == _endpoint_norm_key("http://t/uploads/")


def test_host_case_is_normalized():
    """host 大小写必须同键（DNS 语义等价）。"""
    assert _endpoint_norm_key("http://T/upload") == _endpoint_norm_key("http://t/upload")


def test_query_is_never_merged():
    """**query 绝不合并** —— `?id=1` 与 `?id=2` 是不同资源。

    这是本守卫最不能放松的一条：若把 query 也归一掉，等于把"遍历 id"这类
    核心探测能力直接删掉（误报会归零，漏检会爆）。
    """
    assert _endpoint_norm_key("http://t/a?q=1") != _endpoint_norm_key("http://t/a?q=2")
    assert _endpoint_norm_key("http://t/notes?uid=3") != _endpoint_norm_key("http://t/notes?uid=4")


def test_distinct_paths_keep_distinct_keys():
    """不同路径必须不同键（不能过度合并）。"""
    assert _endpoint_norm_key("http://t/upload") != _endpoint_norm_key("http://t/uploads")
    assert _endpoint_norm_key("http://t/a") != _endpoint_norm_key("http://t/b")


def test_empty_and_garbage_do_not_crash():
    """空值/垃圾输入不得抛异常，也不得把不同候选误并。"""
    for bad in ("", None, "   ", "not a url", "://://", "http://"):
        _endpoint_norm_key(bad)   # 不抛即通过
    assert _endpoint_norm_key("") != _endpoint_norm_key("http://t/a")


# =====================================================================
# 2) _collect_idor_candidates 真的归一了
# =====================================================================

_BRIEF = {
    "crawled_endpoints": [
        "http://t/upload",
        "http://t/upload/",          # 变体：应被合并
        "http://t/uploads",
        "http://t/uploads/",         # 变体：应被合并
        "http://t/notes?uid=3",
        "http://t/notes?uid=4",      # 不同 query：必须都保留
        "http://t/api/order?id=7",
    ],
}

#: 带 ID 参数的拼写变体池 —— 行为断言必须用**真的会进候选**的端点，
#: 否则（如 /upload 无 ID 参数）归一前后都不出候选，断言恒真、没有牙齿。
_ID_BRIEF = {
    "crawled_endpoints": [
        "http://t/item?id=1",
        "http://t/item/?id=1",       # 变体：同一资源、同一参数
        "http://t/item?id=2",        # 不同 query：必须保留
        "http://t/list/?uid=9",
        "http://t/list?uid=9",       # 变体
    ],
}


def test_candidates_drop_spelling_variants():
    """同一资源的拼写变体只出一条候选（带 ID 参数，真会进候选池）。

    注意断言方向：保留的是**首次出现**的形态。本池里 `/list/?uid=9` 排在
    `/list?uid=9` 前面 ⇒ 归一后保留带斜杠的那个（这是"保序"的必然结果，
    不是 bug）。真正要钉的是：**两种拼写不会同时出队**。
    """
    out = _collect_idor_candidates(_ID_BRIEF, "http://t")
    urls = [u for u, _p, _v in out]
    # 尾斜杠变体不得与无斜杠形态同时出现
    assert not ("http://t/item?id=1" in urls and "http://t/item/?id=1" in urls), \
        "同一资源的两种拼写同时出队"
    assert not ("http://t/list?uid=9" in urls and "http://t/list/?uid=9" in urls), \
        "同一资源的两种拼写同时出队"
    # 不同 query 必须都保留
    assert "http://t/item?id=1" in urls or "http://t/item/?id=1" in urls
    assert "http://t/item?id=2" in urls
    assert ("http://t/list?uid=9" in urls) or ("http://t/list/?uid=9" in urls)
    # 3 个不同资源（item?id=1 / item?id=2 / list?uid=9），不是 5 条
    assert len(out) == 3, "归一后应是 3 个不同资源，实际 %d：%s" % (len(out), out)


def test_normalization_preserves_first_seen_form():
    """保留**首次出现**的形态（保序，不重排）。"""
    out = _collect_idor_candidates(_ID_BRIEF, "http://t")
    urls = [u for u, _p, _v in out]
    # `/item?id=1` 在 `/item/?id=1` 之前 ⇒ 保留无斜杠形态
    assert "http://t/item?id=1" in urls
    assert "http://t/item/?id=1" not in urls
    # `/list/?uid=9` 在 `/list?uid=9` 之前 ⇒ 保留带斜杠形态（保序的必然结果）
    assert "http://t/list/?uid=9" in urls
    assert "http://t/list?uid=9" not in urls


def test_candidate_generation_is_deterministic():
    """同输入两次构造 ⇒ 候选集与指纹都相同（P2-9 留痕的前提）。"""
    a = _collect_idor_candidates(_ID_BRIEF, "http://t")
    b = _collect_idor_candidates(_ID_BRIEF, "http://t")
    assert repr(a) == repr(b), "同输入两次构造结果不同"
    assert fingerprint(a) == fingerprint(b), "指纹不同"


# =====================================================================
# 3) RED 对照：去掉归一步骤必须被抓住
# =====================================================================

def test_red_control_without_normalization_variants_survive():
    """RED 对照：**不归一**时尾斜杠变体会各自成候选 ⇒ 去变体断言有牙齿。

    做法（不碰源码，纯逻辑复算）：用与 `_collect_idor_candidates` 相同的
    「(url, param) 精确去重」逻辑跑一遍**未归一**的池，演示 `/upload/` 变体
    确实会存活；而归一版（被测实现）把它拦掉了。两者对比即证明守卫的断言
    **真的在看**归一步骤，而不是永远为真。
    """
    pool = [
        "http://t/item?id=1",
        "http://t/item/?id=1",
        "http://t/item?id=2",
        "http://t/list/?uid=9",
        "http://t/list?uid=9",
    ]

    # ① 未归一：精确去重拦不住尾斜杠变体（5 个 URL 全部各自成候选）
    seen, raw = set(), []
    for u in pool:
        for p in ("id", "uid"):
            if (u, p) in seen:
                continue
            seen.add((u, p))
            raw.append(u)
    assert any(u.endswith("/item/?id=1") for u in raw), (
        "RED 对照失效：不归一时尾斜杠变体居然没出现 ⇒ 对照组构造错了")
    assert len(set(raw)) == 5, "未归一时 5 个拼写应全部存活（实际 %d）" % len(set(raw))

    # ② 被测实现：归一后变体被合并（5 → 3）
    out = _collect_idor_candidates({"crawled_endpoints": pool}, "http://t")
    urls = [u for u, _p, _v in out]
    assert not ("http://t/item?id=1" in urls and "http://t/item/?id=1" in urls), \
        "归一版仍让两种拼写同时出队"
    assert len(out) == 3, "归一后应是 3 个不同资源，实际 %d" % len(out)

    print("[RED CONTROL] 未归一 5 种拼写 vs 归一后 3 个资源 ⇒ 去变体断言有牙齿")


def test_red_control_normalization_anchor_exists_in_source():
    """RED 对照（源码级）：归一步骤必须真的接在 `_collect_idor_candidates` 里。

    防的是"有人删掉接线但保留了 `_endpoint_norm_key` 函数"——那种情况下
    上面的行为断言仍可能通过（若测试用的是已归一的输入），但产品链路已失效。
    """
    src = _src()
    assert "cands = _normed" in src, (
        "`_collect_idor_candidates` 里找不到 `cands = _normed` —— "
        "归一步骤没接线（函数存在但没被调用）")
    assert "_endpoint_norm_key(u)" in src, "归一块没调用 _endpoint_norm_key"
