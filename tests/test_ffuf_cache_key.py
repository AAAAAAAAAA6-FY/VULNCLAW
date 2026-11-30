# -*- coding: utf-8 -*-
"""守卫：FFUF 目录爆破缓存 key 不得「钉死」在同一 target 上（2026-10-19）。

缺陷（真实扫描日志实证）：
  src/vulnclaw/modules/vuln_scanner/directory_ffuf.py 的缓存 key 原本只由
  `ffuf:{target_hash}:{wordlist_mtime或内容md5}` 组成，TTL 又长达 86400s
  （24h）=> 同一 target 下换字典 / 换 rate / 换并发，全部命中同一条旧记录，
  ffuf 从不真跑（日志反复出现「缓存命中 ffuf:400dc6018587e9c8:ae7a854b4eb3
  → 7 条路径，跳过 ffuf」），58 个 GT 端点「枚举零产出」的主因之一。

修复后的契约（本文件逐条钉死）：
  1) 同 target + 同字典 + 同参数，TTL 内命中（不得退化成每轮全跑）
  2) 换字典（内容变化）必须 miss —— 本次修复的核心断言
  3) 换 concurrency / rate 必须 miss
  4) TTL 过期后必须 miss
  5) 红一次反向验证：key 退化回「仅 target」时 2) 必须失败

全部用例走**内存态探针**：不启动真实 ffuf、不联网，只验证 key/命中决策逻辑。
"""

import asyncio
import hashlib
import json

import pytest

from vulnclaw.core_modules.cache import SQLiteCache
from vulnclaw.modules.vuln_scanner import directory_ffuf as D

TARGET = "http://127.0.0.1:8099"

# ffuf 静默形态（-s）真实输出的最小复刻：命中行 = 裸路径（无 [Status: ...] 表格）
_FAKE_STDOUT = chr(10).join([
    ":: Progress: [2/6] :: Job [1/1] :: 20 req/sec :: Errors: 0 ::",
    ".env",
    "composer.json",
    "requirements.txt",
    "media/files",
])

_WORDLIST_A = ["admin", ".env", "composer.json", "requirements.txt", ".git/HEAD"]
_WORDLIST_B = ["admin", ".env", "composer.json", "requirements.txt", ".git/HEAD",
               "actuator/env", "server-status", "wp-config.php.bak"]
_WORDLIST_C = ["actuator", "graphql", "swagger-ui.html", "debug/pprof"]


def _fake_json_rows(paths):
    """按 ffuf `-of json` 的真实 schema 造一份完整输出（残缺守卫的对照组用）。"""
    return {
        "commandline": "ffuf -u http://127.0.0.1:8099/FUZZ -w wl.txt",
        "results": [
            {"input": {"FUZZ": p}, "status": 200, "length": 123,
             "url": TARGET + p, "redirectlocation": "", "content-type": "text/html"}
            for p in paths
        ],
    }


def _write_o_json(args, paths):
    """把 -o 指定的输出文件写成完整 JSON（模拟真实 ffuf 正常退出）。

    2026-10-20 起，**回退解析 stdout** = 残缺结果 = 不写缓存（见
    directory_ffuf.run_ffuf_async 的 stdout_fallback 守卫）。因此凡是「断言缓存
    行为」的用例都必须构造**真实的 -o 输出文件**，否则测到的是残缺路径而非缓存契约。
    """
    args = list(args or [])
    if "-o" not in args:
        return
    out_path = args[args.index("-o") + 1]
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(_fake_json_rows(paths), f)
    except OSError:
        pass


# stdout 回退（-s 裸路径形态）解析出来的命中集合，与 _fake_json_rows 保持一致
_FAKE_HITS = ["/.env", "/composer.json", "/requirements.txt", "/media/files"]


def _make_run_tool(calls):
    async def _fake_run_tool(tool, args=None, timeout=None):
        calls.append({"args": list(args or []), "timeout": timeout})
        _write_o_json(args, _FAKE_HITS)
        return {"returncode": 0, "stdout": _FAKE_STDOUT, "stderr": "", "cmd": "ffuf"}
    return _fake_run_tool


def _install_fake(monkeypatch, tmp_path, calls):
    """把 run_ffuf_async 依赖的外部性全部替换成内存探针。

    - settings.common_dirs / directory_dict_path：喂小字典
    - load_tool_config / run_tool：记录调用 + 返回假输出（不碰 thirdparty/ffuf.exe）
    - _ffuf_cache：换到 tmp_path 下的独立 SQLite（绝不污染真实缓存库）
    """
    monkeypatch.setattr(D.settings, "common_dirs", list(_WORDLIST_A), raising=False)
    # 2026-11-25 SecLists 接入：隔离仓库本机字典，保住 _expected_key 的 wl_hash 口径
    monkeypatch.setattr(D.settings, "seclists_dir", "", raising=False)
    monkeypatch.setattr(D.settings, "directory_dict_path", None, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_concurrency", 10, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_rate", 0, raising=False)
    monkeypatch.setattr(D.settings, "rps", 2, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_cache_key_include_params", True, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_cache_ttl_s", 600, raising=False)
    monkeypatch.setattr(D, "load_tool_config", lambda *a, **k: True, raising=True)
    monkeypatch.setattr(D, "run_tool", _make_run_tool(calls), raising=True)
    monkeypatch.setattr(
        D, "_ffuf_cache",
        SQLiteCache(name="ffuf_test_probe_" + str(abs(hash(str(tmp_path))) % 100000),
                    db_path=str(tmp_path / "ffuf_probe.db"), ttl=600),
        raising=True,
    )


def _switch_wordlist(monkeypatch, wl):
    monkeypatch.setattr(D.settings, "common_dirs", list(wl), raising=False)


async def _probe(concurrency=10):
    return await D.run_ffuf_async(TARGET, concurrency=concurrency, timeout=60)


def _expected_key(concurrency=10, rate=2, tail=None):
    """按修复后的口径复算缓存 key（用于直接操作缓存条目）。"""
    tail = tail or []
    th = hashlib.sha256(TARGET.encode("utf-8")).hexdigest()[:16]
    parts = [f"c={concurrency}", f"r={rate}", "ext=none",
             f"tail={len(tail)}:{hashlib.md5(chr(124).join(tail).encode('utf-8')).hexdigest()[:10]}"]
    suffix = ":" + hashlib.md5("|".join(parts).encode("utf-8")).hexdigest()[:10]
    return f"ffuf:{th}:{hashlib.md5(chr(124).join(_WORDLIST_A).encode('utf-8')).hexdigest()[:12]}{suffix}"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """缓存默认开启（VULNCLAW_FFUF_CACHE 未设 = "1"）。"""
    monkeypatch.delenv("VULNCLAW_FFUF_CACHE", raising=False)


def test_same_target_same_dict_hits_within_ttl(monkeypatch, tmp_path):
    """契约 1：同 target+同字典+同参数，TTL 内第二次必须命中、不得再跑 ffuf。"""
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)

    first = asyncio.run(_probe())
    assert len(calls) == 1, "第一次必须真跑 ffuf"
    assert first, "stdout 回退解析必须产出命中路径"

    second = asyncio.run(_probe())
    assert len(calls) == 1, f"同 target+同字典 TTL 内不得再跑 ffuf，实际调用 {len(calls)} 次"
    assert second == first, "命中必须返回与首轮一致的路径集合"


def test_different_wordlist_must_miss(monkeypatch, tmp_path):
    """契约 2：换字典必须 miss 并真跑（核心断言：修「缓存钉死」）。"""
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)

    r1 = asyncio.run(_probe())
    assert len(calls) == 1

    # 同一 target，字典内容变化（多几条）
    _switch_wordlist(monkeypatch, _WORDLIST_B)
    r2 = asyncio.run(_probe())
    assert len(calls) == 2, "换字典后缓存必须失效、ffuf 必须真跑"
    assert r2 == r1, "两次用同一份假输出，路径集合应一致（差异只在调用次数）"

    # 再换一份完全不同的字典
    _switch_wordlist(monkeypatch, _WORDLIST_C)
    asyncio.run(_probe())
    assert len(calls) == 3, "第三次换字典仍必须 miss"


def test_different_params_must_miss(monkeypatch, tmp_path):
    """契约 3：换 concurrency / rate 必须 miss（参数指纹进 key）。"""
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)

    asyncio.run(_probe())
    assert len(calls) == 1

    # concurrency 变化（先抬高 settings 硬上限，否则被 ffuf_concurrency 卡住）
    monkeypatch.setattr(D.settings, "ffuf_concurrency", 50, raising=False)
    asyncio.run(_probe(concurrency=40))
    assert len(calls) == 2, "换 concurrency 后缓存必须失效"

    # rate 变化（settings.ffuf_rate 直接进 argv 的 -rate）
    monkeypatch.setattr(D.settings, "ffuf_concurrency", 10, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_rate", 25, raising=False)
    asyncio.run(_probe())
    assert len(calls) == 3, "换 rate 后缓存必须失效"

    # 同参再跑一次 => 命中，不再调用
    asyncio.run(_probe())
    assert len(calls) == 3, "参数复原后必须命中 TTL 内的缓存"


def test_ttl_expiry_must_miss(monkeypatch, tmp_path):
    """契约 4：TTL 过期后必须 miss 并真跑。"""
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)

    first = asyncio.run(_probe())
    assert len(calls) == 1

    # 把同一条 key 的值改成一个立即过期的记录（set 的 ttl=-1 => 已过期）
    D._ffuf_cache.set(_expected_key(), {"dirs": ["stale-dir"], "not_found": []}, ttl=-1)

    r = asyncio.run(_probe())
    assert len(calls) == 2, "TTL 过期后缓存必须失效、ffuf 必须真跑"
    # 2026-10-20：契约升级为「历史命中 ∪ 本轮命中」并集后（见
    # test_incremental_returns_history_union），过期记录里的目录会作为**历史**并入返回值——
    # 否则历史命中被永久丢弃、攻击面随轮次单调收缩（R7/R9 实证）。
    # 原断言「过期旧值不得回流」与并集契约结构性冲突，故改为钉死更精确的契约：
    # 过期记录既不得短路（必须真跑，见上一条断言），也不得取代本轮结果，只能作为历史并入。
    assert set(r) == set(first) | {"stale-dir"}, (
        f"过期记录的旧值只能作为历史并入并集，不得取代本轮结果，实际 {r}"
    )


def test_incremental_returns_history_union(monkeypatch, tmp_path):
    """契约 6：增量模式必须返回「历史命中 ∪ 本轮命中」，且缓存写入并集。

    缺陷（真实扫描 R7/R9 实证）：上一轮已发现的目录在下一轮
      (a) 被从 wordlist 剔除（增量优化，合理，保留）；
      (b) 返回值只含本轮 dirs；
      (c) 缓存被**覆盖写**成只剩本轮 dirs。
    => 历史命中既不重测、也不返回、还被从缓存里删掉，攻击面随扫描轮次单调收缩
       （R7 抹掉 12 条、R9 又抹掉 3 条；R9 日志全文再无 uploads / media/files /
         composer / pom.xml）。
    """
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)

    # 预置一条**已过期**的历史记录：get() miss（不早退），get_raw() 供增量读取
    D._ffuf_cache.set(_expected_key(), {"dirs": ["/old-a", "/old-b"], "not_found": []}, ttl=-1)

    # 本轮 ffuf 只吐出 /new-c（历史目录已被增量剔除、不会重测）
    async def _fake_run_tool(tool, args=None, timeout=None):
        calls.append({"args": list(args or []), "timeout": timeout})
        _write_o_json(args, ["/new-c"])
        return {"returncode": 0, "stdout": "/new-c", "stderr": "", "cmd": "ffuf"}

    monkeypatch.setattr(D, "run_tool", _fake_run_tool, raising=True)

    got = asyncio.run(_probe())
    assert len(calls) == 1, "缓存过期必须真跑 ffuf"
    assert set(got) == {"/old-a", "/old-b", "/new-c"}, (
        f"增量模式必须返回「历史命中 ∪ 本轮命中」，实际 {got}"
    )
    assert len(got) == 3, f"并集必须去重，实际 {got}"

    raw = D._ffuf_cache.get_raw(_expected_key()) or {}
    cached = raw.get("dirs", []) if isinstance(raw, dict) else list(raw)
    assert set(cached) == {"/old-a", "/old-b", "/new-c"}, (
        f"缓存必须写入并集（覆盖写会把历史命中永久抹掉），实际 {cached}"
    )
    assert len(cached) == 3, f"缓存并集必须去重，实际 {cached}"


def test_red_key_only_target_breaks_wordlist_miss(monkeypatch, tmp_path):
    """契约 5（红一次）：key 退化回「仅 target」时，契约 2 必须失败。

    做法：参数组件恒空 + md5 恒定 —— 等价于旧版 `ffuf:{target_hash}` 口径。
    此时代码存在缺陷形态（换字典仍命中），反证 test_different_wordlist_must_miss
    守的是一条真实契约，而不是恒真断言。
    """
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)

    # 旧口径：参数组件恒空 + 字典哈希恒等 => key 只由 target 决定
    monkeypatch.setattr(D, "_ffuf_cache_param_parts", lambda *a, **k: [], raising=True)
    monkeypatch.setattr(D.hashlib, "md5", lambda *a, **k: _ConstMd5(), raising=True)

    asyncio.run(_probe())
    _switch_wordlist(monkeypatch, _WORDLIST_B)
    asyncio.run(_probe())

    # 旧口径下换字典不失效 => 仍是 1 次调用（这就是要修掉的缺陷形态）
    assert len(calls) == 1, (
        "红一次验证：key 退化回仅 target 时换字典不再 miss —— "
        "若此断言失败说明契约 2 在此构造下不成立"
    )


class _ConstMd5:
    def hexdigest(self):
        return "deadbeefcafe"
# ============================================================================
# 2026-10-20：FFUF rate 自适应 + 「残缺结果不得写缓存」守卫
# ============================================================================
# 缺陷（lead 实测确证）：
#   directory_ffuf.py 的 ffuf rate 默认 2/s，字典 531 条 ⇒ 约需 265s，
#   但生产 timeout 只有 120s ⇒ ffuf 中途被杀、`-o json` 输出 0B ⇒ 代码回退
#   解析 stdout 表格只拿到前几条（R10 实测只发现 5 个目录，实际可达 20 个）。
#   lead 手工实测同一 531 条字典打 http://127.0.0.1:8090/（-mc 200）：
#     -t 20 -rate 0   → 1 秒 13 条
#     -t 5  -rate 50  → 11 秒 20 条（正确，多出 requirements.txt / pom.xml /
#                       package-lock.json / yarn.lock / Gemfile.lock / package.json / file）
#     -t 10 -rate 2   → 200 秒被杀、无输出文件
#   本段钉死两个契约：
#     A) 回环/私网目标：est_seconds > timeout*0.8 时把 -rate 抬到
#        ceil(len(wordlist)/(timeout*0.8))，公网目标一律不提；
#     B) 因超时被杀导致 -o 输出缺失/0B、只能回退解析 stdout 的**残缺**结果
#        不得写缓存（否则一次残缺快照把 600s TTL 钉死）。
#
# 用例 1/2/3 中「公网目标」用 `example.test`（RFC 2606 保留 TLD，绝不可能是真实资产），
# 且全部走内存探针，不启动真实 ffuf、不联网。

_WORDLIST_BIG = [f"dir{i}" for i in range(531)]  # 生产同规模：531 条
_PUBLIC_TARGET = "http://example.test"           # 公网形态（非回环/非私网）


def _rate_from_args(args):
    """从 ffuf argv 取 -rate 的值（缺省返回 None，表示不限速）。"""
    args = list(args or [])
    if "-rate" not in args:
        return None
    i = args.index("-rate")
    return int(args[i + 1]) if i + 1 < len(args) else None


def _install_big_dict(monkeypatch, calls, stdout=_FAKE_STDOUT):
    """喂 531 条字典 + 记录调用；run_tool 返回正常 stdout（真跑形态）。"""
    monkeypatch.setattr(D.settings, "common_dirs", list(_WORDLIST_BIG), raising=False)
    monkeypatch.setattr(D.settings, "directory_dict_path", None, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_concurrency", 20, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_rate", 2, raising=False)   # 生产默认 rate=2/s
    monkeypatch.setattr(D.settings, "rps", 2, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_cache_key_include_params", True, raising=False)
    monkeypatch.setattr(D.settings, "ffuf_cache_ttl_s", 600, raising=False)
    monkeypatch.setattr(D, "load_tool_config", lambda *a, **k: True, raising=True)

    async def _fake_run_tool(tool, args=None, timeout=None):
        calls.append({"args": list(args or []), "timeout": timeout})
        return {"returncode": 0, "stdout": stdout, "stderr": "", "cmd": "ffuf"}

    monkeypatch.setattr(D, "run_tool", _fake_run_tool, raising=True)


def _install_cache(monkeypatch, tmp_path, tag="probe"):
    monkeypatch.setattr(
        D, "_ffuf_cache",
        SQLiteCache(name="ffuf_rate_probe_" + tag + str(abs(hash(str(tmp_path))) % 100000),
                    db_path=str(tmp_path / ("ffuf_" + tag + ".db")), ttl=600),
        raising=True,
    )


def test_local_target_rate_escalated(monkeypatch, tmp_path):
    """契约 A（本地）：531 条字典 + timeout=60s + rate=2/s ⇒ 按 timeout 跑不完，
    对回环目标必须把 -rate 抬到 ceil(531/(60*0.8))=ceil(11.0625)=12。"""
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)
    _install_big_dict(monkeypatch, calls)
    _install_cache(monkeypatch, tmp_path, "local")

    asyncio.run(D.run_ffuf_async(TARGET, concurrency=20, timeout=60))

    assert len(calls) == 1, "必须真跑一次 ffuf"
    rate = _rate_from_args(calls[0]["args"])
    # est_seconds = 531/2 = 265.5 > 60*0.8 = 48 ⇒ 提速率
    # 需要的 rate = ceil(531/48) = 12
    assert rate == 12, (
        f"本地目标 rate 必须从 2 提升到 ceil(531/48)=12，实际 -rate={rate}；"
        f"argv={calls[0]['args']}"
    )
    assert rate * 60 * 0.8 >= len(_WORDLIST_BIG), (
        f"提升后的 rate 必须让字典能在 timeout*0.8 内跑完，实际 rate={rate}"
    )


def test_public_target_rate_not_escalated(monkeypatch, tmp_path):
    """契约 A（公网）：同一份 531 条字典，公网目标一律不提 rate（保持 settings 原值 2）。"""
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)
    _install_big_dict(monkeypatch, calls)
    _install_cache(monkeypatch, tmp_path, "public")

    asyncio.run(D.run_ffuf_async(_PUBLIC_TARGET, concurrency=20, timeout=60))

    assert len(calls) == 1, "必须真跑一次 ffuf"
    rate = _rate_from_args(calls[0]["args"])
    assert rate == 2, (
        f"公网目标不得提速（rate 必须保持 settings 原值 2），实际 -rate={rate}；"
        f"argv={calls[0]['args']}"
    )


def test_timeout_killed_stdout_fallback_must_not_cache(monkeypatch, tmp_path):
    """契约 B：ffuf 被杀 + -o 输出为空/缺失 ⇒ 回退解析 stdout 的残缺结果不得写缓存。

    构造：run_tool 返回 returncode=124（超时被杀）、-o 输出文件被清空（0B），
    stdout 里只有前几条命中（真实残缺形态）。断言 cache.set 未被调用。
    """
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)
    _install_big_dict(monkeypatch, calls)
    _install_cache(monkeypatch, tmp_path, "killed")

    set_calls = []
    _real_set = D._ffuf_cache.set

    def _spy_set(key, value, ttl=None):
        set_calls.append({"key": key, "value": value})
        return _real_set(key, value, ttl=ttl)

    monkeypatch.setattr(D._ffuf_cache, "set", _spy_set, raising=True)

    # 超时被杀：returncode != 0；同时把 -o 输出文件清空成 0B（模拟被杀时半写/未写）
    async def _killed_run_tool(tool, args=None, timeout=None):
        calls.append({"args": list(args or []), "timeout": timeout})
        _args = list(args or [])
        if "-o" in _args:
            out_path = _args[_args.index("-o") + 1]
            try:
                with open(out_path, "w", encoding="utf-8"):
                    pass  # 0B
            except OSError:
                pass
        return {"returncode": 124, "stdout": _FAKE_STDOUT, "stderr": "context deadline", "cmd": "ffuf"}

    monkeypatch.setattr(D, "run_tool", _killed_run_tool, raising=True)

    got = asyncio.run(D.run_ffuf_async(TARGET, concurrency=20, timeout=60))

    assert got, "残缺结果仍应返回（不丢已有命中），只是不写缓存"
    assert set_calls == [], (
        f"超时被杀 + stdout 回退的残缺结果不得写缓存，实际写入 {set_calls}"
    )

def test_killed_but_complete_json_may_cache(monkeypatch, tmp_path):
    """边界：ffuf 被杀（returncode=124）但 `-o json` 已完整落盘 ⇒ 这是**可信**结果，
    允许写缓存。「是否可信」的判据是能否解析出 JSON 结果集，不是退出码。

    与上一条用例互补：上一条证明「-o 缺失/0B ⇒ 不写」，本条证明守卫**没有过度收紧**
    （否则一旦 ffuf 有非 0 退出，全部结果都进不了缓存，缓存层形同报废）。
    """
    calls = []
    _install_fake(monkeypatch, tmp_path, calls)
    _install_big_dict(monkeypatch, calls)
    _install_cache(monkeypatch, tmp_path, "killed_ok")

    set_calls = []
    _real_set = D._ffuf_cache.set

    def _spy_set(key, value, ttl=None):
        set_calls.append(value)
        return _real_set(key, value, ttl=ttl)

    monkeypatch.setattr(D._ffuf_cache, "set", _spy_set, raising=True)

    async def _killed_but_json(tool, args=None, timeout=None):
        calls.append({"args": list(args or []), "timeout": timeout})
        _write_o_json(args, _FAKE_HITS)   # JSON 完整落盘
        return {"returncode": 124, "stdout": _FAKE_STDOUT, "stderr": "deadline", "cmd": "ffuf"}

    monkeypatch.setattr(D, "run_tool", _killed_but_json, raising=True)

    got = asyncio.run(D.run_ffuf_async(TARGET, concurrency=20, timeout=60))

    assert got, "JSON 完整时必须返回命中"
    assert len(set_calls) == 1, (
        f"JSON 完整落盘（即便 returncode!=0）属于可信结果，应当写缓存，实际写入 {len(set_calls)} 次"
    )


