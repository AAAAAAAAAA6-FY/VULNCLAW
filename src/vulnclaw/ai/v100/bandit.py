# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/v100/bandit.py
"""
SP16.1 上下文多臂老虎机（轻量在线 RL 决策层）

痛点对照：smart_queue 的 priority 由任务创建时静态写入（engine_priority 表），
没有"这个 (目标, 参数, 引擎) 组合到底出不出货"的跨扫描记忆——每轮都从头
推理，缺少前沿 RL 决策层的"肌肉记忆"。

本模块用最轻量的 Thompson 采样（stdlib random.betavariate，零新依赖）：
- 组合键：target|param|engine 三元组（任意缺失位降级为空串）
- 回报：hit（该组合产出 finding，由 orchestrator._add_finding 回注）/
        fail（该组合任务执行失败，由 SmartTaskQueue.complete_task(success=False) 回注）
- 决策：p ~ Beta(hits+1, fails+1)，offset = round((p-0.5)*2*influence)，
        加到基础 priority 上并 clamp 到 1..10
- 无样本组合返回基础值原样（默认关 / 无数据时零行为回归）
- 可选 JSONL 反馈飞轮：feedback 逐条落盘，作为未来正式 RL 策略网络的训练数据
- SP17.1 可选策略加载：ContextualBandit.from_policy / load_policy 加载
  bandit_policy.json，adjust() 在命中的策略组合上按 action（boost/penalty/hold）
  调整，无策略记录时回退 Thompson 采样（未加载策略时行为与纯 Thompson 完全一致）。

纪律：无 emoji、轻量、异常优雅降级（B heap 规则同源）。
"""
import json
import os
import random
import threading
import time
import hashlib
from pathlib import Path

from vulnclaw.core.logger import logger


def bandit_key(target: str = "", param: str = "", engine: str = "",
               channel: str = "") -> str:
    """组合键：target|param|engine|channel，缺失位降级为空串。

    channel 维度（A5）：区分产生同一注入点的任务来源（source，缺省回退
    type）。**跨 channel 任务共存是刻意的**：不同 channel 的同注入任务
    会共存（可能重复执行）——dedup 的本意是防同 channel 重复入队，而跨
    channel 任务携带不同 hint/预算语义（参数级 vs 端点级 bundle），跨
    channel 静默互吞曾吃光端点级任务（tests/test_taskgen_crawl_bundle_cap.py
    8 红事故）；残余重复由 finding 层去重兜底（orchestrator._seen_ut /
    deterministic_dedupe）。channel 默认 ""（既有调用方零改动），为空时
    键仅比旧行为多一个尾部空段。
    """
    return "|".join([str(target or ""), str(param or ""), str(engine or ""),
                     str(channel or "")])


def bandit_key_v2(tech: str = "", param: str = "", engine: str = "",
                  family: str = "", channel: str = "") -> str:
    """P3-⑤ 跨目标可迁移组合键：v2|tech|param|engine|payload_family|channel。

    为什么需要 v2：v1 键含 target → 每个新目标都是冷启动，学到的经验
    **永不迁移**（跨扫描记忆实质是断的）。v2 去掉 target、换成技术栈与
    payload 族，让"PHP 站点的 sqli 参数用什么 payload 出货"这类知识可复用。
    v1 键与既有统计/策略文件完全不动，二者由调用方按 v2 开关选择。
    channel 维度（A5）同 bandit_key：跨 channel 任务共存是刻意的，
    残余重复由 finding 层去重兜底。
    """
    return "|".join([
        "v2", str(tech or ""), str(param or ""), str(engine or ""),
        str(family or ""), str(channel or ""),
    ])


def key_from_task(task_data: dict, v2: bool = False) -> str:
    """从任务 data 提取组合键（engine_bundle 取 engines 首项 / 单引擎取 engine 字段）。

    v2=True 时用可迁移键（tech_stack + payload_family 代替 target）；
    缺省 False 保持 v1 行为（键形态：旧三段 + 末段 channel，空 channel
    时仅多一个尾部空段，既有统计/策略不受影响）。
    channel 维度（A5）：source 优先、回退 type，区分参数级与端点级等
    任务来源。跨 channel 任务共存是刻意的（可能重复执行，残余重复由
    finding 层去重兜底）；已知的遗留错位：key_from_finding 侧 finding
    dict 无 source/type 语义 channel 字段（取 ""），与带 channel 任务的
    bandit 键差一个尾段——与旧代码多引擎 bundle 下 finding 非首引擎时
    键错位同类，修复需主线给 finding 盖 channel 戳，超出本文件。
    """
    if not isinstance(task_data, dict):
        return ""
    param = task_data.get("param") or ""
    engines = task_data.get("engines")
    engine = engines[0] if isinstance(engines, list) and engines else (task_data.get("engine") or "")
    channel = str(task_data.get("source") or task_data.get("type") or "")
    if v2:
        tech = task_data.get("tech") or task_data.get("tech_stack") or ""
        if isinstance(tech, (list, tuple)):
            tech = tech[0] if tech else ""
        return bandit_key_v2(tech=str(tech or ""), param=param, engine=engine,
                             family=str(task_data.get("payload_family") or ""),
                             channel=channel)
    target = task_data.get("target") or task_data.get("url") or ""
    return bandit_key(target=target, param=param, engine=engine, channel=channel)


def key_from_finding(finding: dict) -> str:
    """从 finding 提取组合键（finding 里参数字段名是 parameter）。"""
    if not isinstance(finding, dict):
        return ""
    target = finding.get("url") or ""
    param = finding.get("parameter") or finding.get("param") or ""
    engine = finding.get("engine") or finding.get("source") or ""
    return bandit_key(target=target, param=param, engine=engine)


class ContextualBandit:
    """上下文多臂老虎机：按组合命中史调整任务优先级（线程安全）。"""

    def __init__(self, influence: int = 2, feed_dir: str = "", enabled: bool = True,
                 state_path: str = "", seed: int | None = None):
        self._influence = max(1, int(influence))
        self._feed_dir = str(feed_dir or "")
        self.enabled = enabled
        self._state_path = str(state_path or "")
        self._stats: dict[str, dict[str, int]] = {}
        self._policy_combos: dict[str, str] = {}  # key -> boost|penalty|hold
        self._policy_influence: int = self._influence
        self._lock = threading.Lock()
        # 2026-10-26 可复现性修复（RUN_TO_RUN_VARIANCE 实验定位的最大抖动源）：
        # 原实现用 **stdlib 全局 random**（`random.betavariate`，无独立实例、无 seed）。
        # 实测后果：同一目标、同一 profile、同一 commit 连扫三轮，候选优先级每轮不同
        # （20/17 项优先级不同）⇒ 出队序不同 ⇒ 预算收紧时保留的候选不同 ⇒
        # **vulns 极差 15、pending 极差 89、发现集波动 17.4%**。
        #
        # 修法：改为**实例私有**的 `random.Random`。
        #   · `seed=None`（默认）⇒ 用**确定性派生 seed**：由 (influence, 排序后的 stats) 哈希得到。
        #     ⇒ 同一份命中史必然采到同一个 p ⇒ **同输入同输出**（可复现）。
        #   · `seed=<int>` ⇒ 显式 seed（实验/回放用）。
        #   · 全局 random 不再被本模块污染（也避免与其它模块的随机需求互相干扰）。
        self._seed = seed
        self._rng = random.Random(seed if seed is not None else 0)
        self._reseed_counter = 0
        #: Beta 采样注入点（默认 None ⇒ 走确定性派生）。测试用它精确控制 p，
        #: 不必 monkeypatch 全局 random。签名：`(a: float, b: float) -> float`。
        self._sampler = None
        if self._state_path:
            self.load_state()

    # ---------- 策略加载（SP17.1 可选） ----------
    @classmethod
    def from_policy(cls, policy_path: str, influence: int = 2, feed_dir: str = "", enabled: bool = True):
        """从策略文件构造（SP17.1）：加载轻量训练策略，命中组合按 action 调整。"""
        bandit = cls(influence=influence, feed_dir=feed_dir, enabled=enabled)
        bandit.load_policy(policy_path)
        return bandit

    def load_policy(self, policy_path: str) -> bool:
        """加载策略文件（bandit_policy.json）。失败优雅降级为纯 Thompson（返回 False）。"""
        try:
            data = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            logger.debug("[SP17.1] bandit 策略加载失败，保持默认 Thompson", exc_info=True)
            return False
        combos = data.get("combos") or {}
        with self._lock:
            self._policy_combos = {
                str(k): str((v or {}).get("action") or "hold")
                for k, v in combos.items() if isinstance(v, dict)
            }
            inf = data.get("calibrated_influence")
            self._policy_influence = max(1, int(inf)) if isinstance(inf, (int, float)) else self._influence
        return True

    # ---------- 查询 ----------
    def has_sample(self, key: str) -> bool:
        """该组合是否已有样本（有样本才参与决策，无样本返回 base 原值）。"""
        if not self.enabled or not key:
            return False
        with self._lock:
            return key in self._stats

    def adjust(self, base: int, key: str) -> int:
        """决策：有策略记录按策略 action 调整，否则回退 Thompson 采样（clamp 1..10）。"""
        if not self.enabled or not key:
            return int(base)
        # 策略优先：命中组合按 action 调整
        if self._policy_combos:
            with self._lock:
                action = self._policy_combos.get(key)
            if action is not None:
                if action == "boost":
                    return max(1, min(10, int(base) + self._policy_influence))
                if action == "penalty":
                    return max(1, min(10, int(base) - self._policy_influence))
                return int(base)  # hold：不调整
        # 回退：Thompson 采样
        if not self.has_sample(key):
            return int(base)
        with self._lock:
            st = self._stats[key]
            hits, fails = int(st.get("hits", 0)), int(st.get("fails", 0))
        # 2026-10-26 可复现性：用**实例私有 RNG**，且每次按 (key, hits, fails)
        # 重新派生一个确定性子种子 ⇒ 同一个 (key, 命中史) 永远采到同一个 p。
        # 这与"每轮不同"的旧行为是**有意的行为变更**：可复现性优先于探索随机性
        # （探索随机性应由显式 seed 的 A/B 实验提供，而不是默认污染生产扫描）。
        #
        # `self._sampler` 是**注入点**（默认 None ⇒ 走确定性派生）：测试可以替换它
        # 来精确控制 p，而不必去 monkeypatch 全局 random（那既污染其它模块，
        # 也无法验证"不碰全局"这条纪律）。
        if self._sampler is not None:
            p = self._sampler(hits + 1, fails + 1)
        else:
            p = self._deterministic_beta(key, hits, fails)
        offset = round((p - 0.5) * 2.0 * self._influence)
        return max(1, min(10, int(base) + offset))

    def _deterministic_beta(self, key: str, hits: int, fails: int) -> float:
        """按 (key, hits, fails) 派生确定性 Beta 样本。

        做法：把三元组序列化后取 sha256 前 8 字节作 seed，喂给实例私有的
        `random.Random`。同一个输入永远得到同一个输出；不同 key / 不同命中史
        得到不同样本（保留 Thompson 采样的"按证据分化"语义）。

        **显式 `seed=` 的作用域**：构造时传了 `seed` 时，它作为**全局前缀**混入
        派生材料（`seed|key|hits|fails`）⇒ 同 seed 仍可复现、不同 seed 给出不同
        决策（实验/回放用）；`seed=None`（生产默认）时材料里没有这一项，
        行为与"按命中史确定性派生"完全一致。
        """
        material = "%s|%d|%d" % (str(key), int(hits), int(fails))
        if self._seed is not None:
            material = "%d|%s" % (int(self._seed), material)
        digest = hashlib.sha256(material.encode("utf-8", "replace")).digest()
        sub_seed = int.from_bytes(digest[:8], "big")
        rng = random.Random(sub_seed)
        return rng.betavariate(hits + 1, fails + 1)

    # ---------- 回注 ----------
    def record(self, key: str, hit: bool) -> None:
        """记录一次样本（hit=True 出漏洞 / hit=False 执行失败）。"""
        if not self.enabled or not key:
            return
        field = "hits" if hit else "fails"
        with self._lock:
            st = self._stats.setdefault(key, {"hits": 0, "fails": 0})
            st[field] = int(st.get(field, 0)) + 1
        self._write_feed(key, hit)
        if self._state_path:
            self.save_state()

    def _write_feed(self, key: str, hit: bool) -> None:
        """反馈飞轮：JSONL 逐条追加（可选；写失败仅 debug，不阻塞）。"""
        if not self._feed_dir:
            return
        try:
            path = Path(self._feed_dir) / "bandit_feedback.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "ts": round(time.time(), 3),
                    "key": key,
                    "hit": bool(hit),
                    **self._stats.get(key, {"hits": 0, "fails": 0}),
                }, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001
            logger.debug("[SP16.1] bandit 反馈落盘失败，跳过", exc_info=True)

    # ---------- 状态持久化（P3-⑤） ----------
    def load_state(self) -> bool:
        """加载跨扫描状态（bandit 统计落盘文件）。失败返回 False（等同冷启动）。"""
        if not self._state_path:
            return False
        try:
            data = json.loads(Path(self._state_path).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            logger.debug("[P3-⑤] bandit 状态加载失败，按冷启动处理")
            return False
        stats = data.get("stats") or {}
        with self._lock:
            for k, v in stats.items():
                if isinstance(v, dict):
                    self._stats[str(k)] = {
                        "hits": int(v.get("hits", 0)),
                        "fails": int(v.get("fails", 0)),
                    }
        return True

    def save_state(self) -> bool:
        """原子写状态（tmp + os.replace，避免半截文件）。"""
        if not self._state_path:
            return False
        try:
            p = Path(self._state_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(p.suffix + ".tmp")
            tmp.write_text(json.dumps({
                "ts": round(time.time(), 3),
                "stats": self.stats(),
            }, ensure_ascii=False), encoding="utf-8")
            os.replace(str(tmp), str(p))
            return True
        except Exception:  # noqa: BLE001
            logger.debug("[P3-⑤] bandit 状态落盘失败，跳过", exc_info=True)
            return False

    # ---------- 诊断 ----------
    def stats(self) -> dict:
        with self._lock:
            return dict(self._stats)

    def snapshot(self, top: int = 20) -> dict:
        """按 hits 排序的诊断快照（便于排查高产出/高沉默组合）。"""
        with self._lock:
            rows = []
            for k, st in self._stats.items():
                n = int(st.get("hits", 0)) + int(st.get("fails", 0))
                if n:
                    rows.append({
                        "key": k,
                        "hits": int(st.get("hits", 0)),
                        "fails": int(st.get("fails", 0)),
                        "hit_rate": round(int(st.get("hits", 0)) / max(1, n), 3),
                    })
        rows.sort(key=lambda r: r["hits"], reverse=True)
        return {"total_combos": len(rows), "top": rows[:max(1, int(top))]}


__all__ = ["ContextualBandit", "bandit_key", "key_from_finding", "key_from_task"]