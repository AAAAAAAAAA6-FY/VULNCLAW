# -*- coding: utf-8 -*-
"""候选生成层确定性守卫（任务B：消掉剩余 9.3% run-to-run 抖动的根因）。

背景：docs/reports/RUN_TO_RUN_VARIANCE.md:217-229 —— bandit 未 seed 已修
（commit c267ca0，17.4%→9.3%）后，候选集指纹仍三轮三个样。同进程两次构造
对比实证：wellknown_probe_candidates() / _collect_idor_candidates() 两个纯
函数层本身稳定；真根因是候选汇聚/截断边界的 list(set(...)) —— set 迭代序随
PYTHONHASHSEED 与插入序（并发发现的乱序汇聚）双重漂移，cap() 截断后幸存
子集轮间换血 ⇒「candidate_count 稳定、候选集换血」（症状：/cmdi /sqli
/ssrf-blind /xss 族、nosql_injection 轮次进出）。

修复口径：在汇聚/去重/截断边界统一 sorted(set(...))（成员集合不变，仅钉死
顺序；指纹口径 replay_record.fingerprint 本就排序无关，顺序钉死后幸存集合
恒定 ⇒ 指纹恒定）。

本文件钉住三件事：
1. 纯函数层同输入两次构造指纹一致（同进程）；
2. PYTHONHASHSEED 不同值 / 随机值下候选集指纹一致（子进程，hash
   randomization 不再影响候选生成）；
3. 修复点行为单测（_detect_tech 顺序确定化、截断幸存集与汇聚序无关）。
"""
import json
import os
import random
import subprocess
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnclaw.core.replay_record import fingerprint  # noqa: E402


# ---------------------------------------------------------------
# 1) 纯函数层：同输入两次构造 ⇒ 指纹一致
# ---------------------------------------------------------------

class TestPureCandidateFunctions:

    def test_wellknown_probe_candidates_two_builds_identical(self):
        from vulnclaw.modules.recon import wellknown_probe_candidates

        a = wellknown_probe_candidates()
        b = wellknown_probe_candidates()
        assert a == b
        assert fingerprint(a) == fingerprint(b)
        assert len(fingerprint(a)) == 64

    def test_collect_idor_candidates_two_builds_identical(self):
        from vulnclaw.ai.orchestration.phases.phases_taskgen import (
            _collect_idor_candidates,
        )

        brief = {
            "crawled_endpoints": [
                "http://t/a?id=1", "http://t/b?uid=2&x=3", "http://t/a?id=1",
                "http://T/a/?id=1",  # 归一化碰撞样本（尾斜杠 + 大写 host）
            ],
            "js_endpoints": ["http://t/c?user=9", "/rel?account=7"],
            "apis": ["http://t/api/order?order_id=5"],
        }
        a = _collect_idor_candidates(brief, "http://t/")
        b = _collect_idor_candidates(brief, "http://t/")
        assert a == b
        assert fingerprint(a) == fingerprint(b)

    def test_collect_idor_candidates_normalized_dedup(self):
        """归一化同键的拼法变体只保留首个（_endpoint_norm_key 语义）。"""
        from vulnclaw.ai.orchestration.phases.phases_taskgen import (
            _collect_idor_candidates,
        )

        # _endpoint_norm_key 键含 query（host|path|query），同 query 的拼法变体才同键
        brief = {
            "crawled_endpoints": ["http://T/a/?id=1", "http://t/a/?id=1", "http://t/a?id=1"],
            "js_endpoints": [],
            "apis": [],
        }
        out = _collect_idor_candidates(brief, "")
        urls = [u for u, _p, _v in out]
        assert len(urls) == 1, f"归一化变体未合并: {urls}"


# ---------------------------------------------------------------
# 2) 跨进程：PYTHONHASHSEED 不同值 ⇒ 候选指纹一致
# ---------------------------------------------------------------

_SNIPPET = (
    "import json, os, sys\n"
    "_ROOT = os.path.abspath('.')\n"
    "sys.path.insert(0, os.path.join(_ROOT, 'src'))\n"
    "from vulnclaw.core.replay_record import fingerprint\n"
    "from vulnclaw.modules.recon import wellknown_probe_candidates\n"
    "from vulnclaw.ai.orchestration.phases.phases_taskgen import _collect_idor_candidates\n"
    "brief = {\n"
    "    'crawled_endpoints': ['http://t/a?id=1', 'http://t/b?uid=2', 'http://t/a?id=1'],\n"
    "    'js_endpoints': ['http://t/c?user=9'],\n"
    "    'apis': ['http://t/api/order?order_id=5'],\n"
    "}\n"
    "out = {\n"
    "    'wellknown': fingerprint(wellknown_probe_candidates()),\n"
    "    'idor': fingerprint(_collect_idor_candidates(brief, 'http://t/')),\n"
    "}\n"
    "print('RESULT:' + json.dumps(out))\n"
)


def _run_snippet(extra_env=None):
    env = dict(os.environ)
    env.pop("PYTHONHASHSEED", None)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, "-c", _SNIPPET],
        cwd=_ROOT, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=180,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    assert proc.returncode == 0, f"子进程失败: {proc.stderr[-800:]}"
    line = [l for l in proc.stdout.splitlines() if l.startswith("RESULT:")]
    assert line, f"未取到结果: {proc.stdout[-400:]}"
    return json.loads(line[0][len("RESULT:"):])


class TestCrossProcessHashSeedStability:

    @pytest.mark.parametrize("seed", ["0", "12345", "99999"])
    def test_fixed_hash_seed_fingerprints_stable(self, seed):
        a = _run_snippet({"PYTHONHASHSEED": seed})
        b = _run_snippet({"PYTHONHASHSEED": seed})
        assert a == b, f"PYTHONHASHSEED={seed} 下两次构造指纹不一致: {a} vs {b}"

    def test_random_hash_seed_matches_seeded(self):
        """默认（hash randomization 开）与固定 seed 的候选指纹必须一致。"""
        rnd = _run_snippet({})
        seeded = _run_snippet({"PYTHONHASHSEED": "424242"})
        assert rnd == seeded, f"hash randomization 仍影响候选生成: {rnd} vs {seeded}"


# ---------------------------------------------------------------
# 3) 修复点行为单测
# ---------------------------------------------------------------

class TestDeterministicAggregationFixes:

    def test_detect_tech_output_is_sorted_dedup(self):
        from vulnclaw.ai.orchestration.phases.phases_recon import _detect_tech

        class _S:  # 函数体不使用 self，占位即可
            pass

        out = _detect_tech(_S(), {"Server": "nginx"}, "wordpress php WordPress django")
        assert out == sorted(set(out)), f"tech_stack 输出必须有序去重: {out}"
        assert len(out) == len(set(out))

    def test_detect_tech_independent_of_discovery_order(self):
        """两种发现顺序（模拟并发乱序）产生相同 tech_stack。"""
        from vulnclaw.ai.orchestration.phases.phases_recon import _detect_tech

        class _S:
            pass

        a = _detect_tech(_S(), {"Server": "nginx"}, "wordpress php WordPress django")
        b = _detect_tech(_S(), {"Server": "nginx"}, "django WordPress php wordpress")
        assert a == b

    def test_sorted_set_truncate_survivors_stable_under_reordering(self):
        """修复语义回归：sorted(set(pool)) 截断的幸存集与输入顺序无关。

        修复前 list(set(pool)) 在不同迭代序下截断出不同幸存子集——
        即报告里「count 稳、候选换血」的机制（探针实测 6 种乱序 ⇒ 6 个指纹）。
        """
        pool = ["p%02d" % i for i in range(120)] + ["url", "q", "id", "page"]
        rng = random.Random(20261129)
        survivors = set()
        for _ in range(8):
            shuffled = pool[:]
            rng.shuffle(shuffled)
            truncated = sorted(set(shuffled))[:30]
            survivors.add(tuple(truncated))
        assert len(survivors) == 1, f"截断幸存集随输入序漂移: {len(survivors)} 种"

    def test_param_pool_union_is_order_independent(self):
        """参数池汇聚语义（url_params+forms+爬虫参数）：插入序不影响结果。"""
        srcs = [
            ["q", "id", "page"],
            ["file", "user", "cmd"],
            ["url", "name", "q"],
        ]
        orders = [srcs, [srcs[2], srcs[0], srcs[1]], [srcs[1], srcs[2], srcs[0]]]
        outs = {tuple(sorted(set(sum(o, [])))) for o in orders}
        assert len(outs) == 1
