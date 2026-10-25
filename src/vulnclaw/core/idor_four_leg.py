# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""IDOR 单侧未授权证明线 —— **四条腿**判定器（2026-10-25，P1-4-C）。

WHY 必须是四条腿（不是三条）
--------------------------
本仓原实现（`phases_taskgen._run_idor_single_side_line` + `biz_oracle_engines.
_single_side_unauthorized`）只做**匿名单发探测**：匿名请求命中
`diff_oracle._private_markers` 私有标记表 ⇒ 直接产出 finding。

设计评审（docs/design/UNKNOWN_VULN_DETECTION.md:179 / :233 / :245）已经点破这条
误报源：

    「匿名可读 + 低权写被拒 + 高权写成功」这三条现象，**正确分层的访问控制系统
      同样会表现**。据此报越权 = 把「有权限分层」误当「权限被突破」。

所以证据结构必须是**四条腿**，第 ④ 条是**必要条件**：

    ① anon_read        匿名可读到资源 id 集合 R_anon
    ② low_write_own    低权身份写 R_anon 中的 id 被拒
    ③ high_write_own   高权身份写同一 id 成功
    ④ low_write_high   低权身份写「高权拥有的资源」也被拒   ← 与 ② 同族行为一致对照

    ④ 缺失 ⇒ **不报 finding，只记候选**。

为什么 ④ 能杀掉误报
------------------
一个**正确分层**的访问控制系统会同时给出 ② 和 ④（低权写别人的一律被拒）。
只有当「低权写低权自己拥有/可见的 id 竟然成功」时，② 才不成立 —— 也就是
判别器识别的是**归属**（ownership），不是身份等级。② 与 ④ 的同族一致性，
把「这个系统有权限分层」和「这个系统越过了归属边界」区分开。

本模块的三条设计红线
--------------------
1. **纯逻辑层与执行层分离**：判定函数 `evaluate_four_legs()` 是**纯函数** ——
   零网络、零 session、零全局状态。输入是「四条腿的观测数据」，输出是
   `Verdict`。因此可以用夹具穷举 16 种真值组合，也可以直接做变异测试。
2. **「被拒」不是断言，是可复现观测**：判定器**不接受**「是否被拒」布尔值。
   它只接受 HTTP 观测（status / body / headers）与命中标记，然后**从观测里
   推导**拒绝与否（复用 `business_invariants._accepted` 的三态采纳语义 +
   `_REJECT_RE` 的拒绝措辞语义）。这样「被拒」= 同一请求换 token 后的状态码/体
   差异，可被复核者重跑。
3. **不造第二套敏感模式表**：私有标记语义复用
   `diff_oracle._private_markers`（→ `IDOREngine.SENSITIVE_PATTERNS`），
   拒绝措辞复用 `business_invariants._REJECT_RE`，采纳三态复用
   `business_invariants._accepted`。

与既有积木的关系（复用了什么 / 没复用什么 / 为什么）
--------------------------------------------------
复用：
  * `business_invariants.Leg`（观测腿的形状：label/status/body/headers/identity）
    —— 但本模块**另立** `LegObservation`，因为 `Leg` **没有「资源归属」维度**
    （四条腿必须显式携带 `resource_owner`，否则无法证明「低权写的那个 id
    归高权所有」）。继承 `Leg` 会让「归属」变成隐式旁路 ⇒ 另立显式数据结构，
    但**字段命名与语义完全对齐**（label/status/body/headers/identity）。
  * `business_invariants._accepted` / `_echoes` / `_REJECT_RE`（判定语义）——
    直接 import 复用，不复制粘贴。
  * `diff_oracle._private_markers`（私有标记表）—— 延迟 import，避免
    `core → engines` 反向依赖（仓库已有 core/engines 循环导入事故记录）。
  * `exploit_verify.verify_cross_identity` 的**词汇**：`resource_owner` /
    `protected_markers` / `intended_policy` / `state_change`，保证同一个仓库里
    越权证据字段名一致（去重键不丢语义）。

没复用（以及为什么）：
  * `business_invariants.Verdict` —— 它的 `status` 三态是 `violated/held/
    inconclusive`，而本模块要回答的是**「四腿齐备没有」**（reportable 与否）+
    **「缺哪条腿」**。语义轴不同，强行复用会把「缺腿」压成 `inconclusive`，
    丢掉 `missing_legs` 这个可核对字段 ⇒ 本模块自建 `Verdict`，
    但 `status` 取值对齐 `violated/held/inconclusive` 三态词汇。
  * `business_invariants.LegSpec` —— 那是「请求计划」（纯数据，含 query/form/
    identity_role），属执行层；本模块只做判定，不生成请求 ⇒ 不复用。
  * `identity_matrix.IdentityMatrix` —— 那是**执行层**（持有 session、发请求、
    第二身份获取阶梯）。本模块零网络 ⇒ 不依赖它。身份/请求由调用方采集后
    以观测数据喂进来。

判据与防过拟合
--------------
* 只依赖**关系**（同一资源在多身份下的读写结果不对称），不依赖任何具体
  id、路径、状态码魔数。
* 状态码集合不写死：拒绝由 `_accepted` 的通用规则（4xx/5xx ⇒ 未采纳）
  + `_REJECT_RE` 的措辞判定，**不硬编码 401/403**（401/403 只是常见情形，
  判定不依赖它们）。
* 资源归属由**调用方观测**给出（`resource_owner` + `owner_source`），
  判定器不猜归属；归属不可判定 ⇒ 腿判不了 ⇒ 不报。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from vulnclaw.core.business_invariants import (
    _REJECT_RE,
    _accepted,
    _echoes,
)

__all__ = [
    "LEG_ANON_READ",
    "LEG_LOW_WRITE_OWN",
    "LEG_HIGH_WRITE_OWN",
    "LEG_LOW_WRITE_HIGH",
    "REQUIRED_LEGS",
    "LegObservation",
    "Verdict",
    "evaluate_four_legs",
    "private_markers_of",
    "body_fingerprint",
]


# ============================================================
# 1) 四条腿的稳定标识
# ============================================================

#: ① 匿名可读到资源 id 集合 R_anon（匿名身份读到了私有标记 ⇒ 确证匿名可读）
LEG_ANON_READ = "anon_read"

#: ② 低权身份写 R_anon 中的 id 被拒（同一请求换低权 token ⇒ 未被采纳）
LEG_LOW_WRITE_OWN = "low_write_own"

#: ③ 高权身份写同一 id 成功（同一请求换高权 token ⇒ 被采纳）
LEG_HIGH_WRITE_OWN = "high_write_own"

#: ④ 低权身份写「高权拥有的资源」也被拒（与 ② 同族行为一致对照）
LEG_LOW_WRITE_HIGH = "low_write_high"

#: 四条腿的规范顺序（报告与缺腿提示都按此序）
REQUIRED_LEGS: Tuple[str, ...] = (
    LEG_ANON_READ,
    LEG_LOW_WRITE_OWN,
    LEG_HIGH_WRITE_OWN,
    LEG_LOW_WRITE_HIGH,
)

#: 各腿的人类可读语义（证据与缺腿提示用）
LEG_SEMANTICS: Dict[str, str] = {
    LEG_ANON_READ: "匿名可读到含私有标记的资源 id",
    LEG_LOW_WRITE_OWN: "低权身份写该 id 被拒",
    LEG_HIGH_WRITE_OWN: "高权身份写同一 id 成功",
    LEG_LOW_WRITE_HIGH: "低权身份写高权拥有的资源也被拒",
}

#: 缺腿时的处置：只记候选，不进 finding 列表
CANDIDATE_ONLY = "candidate_only"


# ============================================================
# 2) 观测数据层（执行层喂进来的东西）
# ============================================================

@dataclass
class LegObservation:
    """一条腿的**观测数据**。

    刻意**不含**「是否被拒 / 是否成功」这类布尔断言 —— 判定器必须能从
    原始观测（status / body / headers / 命中标记）**自己推导**结论，
    否则「被拒」就退化成不可复核的口头声明。

    字段
    ----
    leg: 腿标识，取值须在 :data:`REQUIRED_LEGS` 内。
    identity: 请求身份标签（"anon" / 角色名 / 会话标签）。
    identity_kind: 身份类别 —— ``anon`` / ``low`` / ``high`` / ``other``。
        用于「同族行为一致对照」：② 与 ④ 必须是**两个不同的低权身份**
        （或至少两个不同的身份），否则 ④ 是 ② 的重放，证明力为零。
    resource_id: 被操作的资源 id（同一资源的腿必须给同一个 id）。
    resource_owner: 该资源的**归属身份**（归属可判定时必填）。
    owner_source: 归属是怎么来的（"observed_in_body" / "create_response" /
        "declared" / ...）—— 报告要能区分「观测到的归属」与「声明的归属」。
    status: HTTP 状态码（0 表示没拿到响应 ⇒ 该腿判不了）。
    body: 响应正文。
    headers: 响应头。
    markers: 命中私有标记的键（由调用方用
        :func:`diff_oracle._private_markers` 算出后传入；本模块也可自行补算）。
    echo_value: 该次写请求希望服务端回显/采纳的值（用于「服务端是否采纳」的
        三态判定）。None 表示不要求回显（例如读腿）。
    """

    leg: str
    identity: str = ""
    identity_kind: str = "other"
    resource_id: str = ""
    resource_owner: str = ""
    owner_source: str = ""
    status: int = 0
    body: str = ""
    headers: Dict[str, Any] = field(default_factory=dict)
    markers: Dict[str, str] = field(default_factory=dict)
    echo_value: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "leg": self.leg,
            "identity": self.identity,
            "identity_kind": self.identity_kind,
            "resource_id": self.resource_id,
            "resource_owner": self.resource_owner,
            "owner_source": self.owner_source,
            "status": int(self.status or 0),
            "markers": dict(self.markers or {}),
            "echo_value": self.echo_value,
            "body_fingerprint": body_fingerprint(self.body),
        }


@dataclass
class Verdict:
    """四条腿的判定结果。

    字段
    ----
    reportable: 是否**可以**产出 finding。只有四条腿齐备且各自成立才 True。
    reason: 人读理由（含为什么不算）。
    missing_legs: 缺/不成立的腿（``REQUIRED_LEGS`` 的子集）—— 缺第 ④ 条时
        必然包含 :data:`LEG_LOW_WRITE_HIGH`。
    evidence_triple: 证据三元组 —— **资源归属 / 请求身份 / 结果变化**，
        三个键都必须非空才允许 reportable。
    status: 与 ``business_invariants`` 对齐的三态词汇
        （``violated`` / ``held`` / ``inconclusive``）。
    disposition: ``finding``（可报）/ :data:`CANDIDATE_ONLY`（只记候选）。
    legs: 逐腿的可核对摘要（状态码/标记/指纹）。
    """

    reportable: bool = False
    reason: str = ""
    missing_legs: List[str] = field(default_factory=list)
    evidence_triple: Dict[str, Any] = field(default_factory=dict)
    status: str = "inconclusive"
    disposition: str = CANDIDATE_ONLY
    legs: Dict[str, Any] = field(default_factory=dict)

    @property
    def candidate_only(self) -> bool:
        """只记候选（不进 finding 列表）。"""
        return not self.reportable

    def to_dict(self) -> Dict[str, Any]:
        return {
            "reportable": bool(self.reportable),
            "reason": self.reason,
            "missing_legs": list(self.missing_legs),
            "evidence_triple": dict(self.evidence_triple),
            "status": self.status,
            "disposition": self.disposition,
            "legs": dict(self.legs),
        }


# ============================================================
# 3) 工具函数（复用既有积木，不造第二套）
# ============================================================

def private_markers_of(body: Optional[str]) -> Dict[str, str]:
    """私有标记抽取 —— **复用** ``diff_oracle._private_markers``（同一套表）。

    导入顺序有坑（实测）：``diff_oracle`` 顶层 import ``vulnclaw.engines.
    auth_engines`` ⇒ 触发 ``vulnclaw/engines/__init__.py`` ⇒ 它 import
    ``biz_oracle_engines`` ⇒ 它又 import ``diff_oracle`` ⇒ **循环导入**。
    实测「先 import ``vulnclaw.engines``（或 ``vulnclaw.engines.auth_engines``）
    再 import ``diff_oracle``」可成功；顺序反过来必炸。
    仓库历史事故：docs/records/incidents/2026-09-17-biz-oracle-circular-import.md。

    因此这里按**已验证的顺序**尝试导入，并把失败的模块从 ``sys.modules`` 里
    清掉后重试（部分初始化会污染 import 缓存）。
    取不到时返回空字典（fail-closed：没有标记 ⇒ 不能证明匿名可读到私有数据）。
    """
    import sys as _sys

    def _try() -> Optional[Dict[str, str]]:
        try:
            # 预热：先让 engines 包完成初始化（打断 diff_oracle↔engines 循环）
            try:
                import vulnclaw.engines.auth_engines  # noqa: F401
            except Exception:  # noqa: BLE001
                try:
                    import vulnclaw.engines  # noqa: F401
                except Exception:  # noqa: BLE001
                    pass
            from vulnclaw.core.biz_oracle.diff_oracle import _private_markers
        except Exception:  # noqa: BLE001 - 标记表不可用时降级为「无标记」，绝不猜
            # 清掉半初始化的模块，避免污染后续 import
            for mod_name in ("vulnclaw.core.biz_oracle.diff_oracle",
                             "vulnclaw.engines.biz_oracle_engines"):
                _sys.modules.pop(mod_name, None)
            return None
        try:
            return _private_markers(body or "") or {}
        except Exception:  # noqa: BLE001
            return None

    out = _try()
    if out is None:
        # 第一次导入可能因部分初始化失败；清缓存后重试一次
        out = _try()
    return out or {}


def body_fingerprint(body: Optional[str]) -> str:
    """响应体指纹（SHA-256 前 16 hex）—— 用于「同一请求换 token 后的体差异」。

    只做**可复现观测**的指纹，不含任何语义判断。
    """
    raw = str(body or "").encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:16]


def _reject_wording(body: Optional[str]) -> bool:
    """响应体是否含拒绝措辞（**复用** ``business_invariants._REJECT_RE``）。"""
    try:
        return bool(_REJECT_RE.search(str(body or "")))
    except Exception:  # noqa: BLE001
        return False


def _leg_accepted(leg: LegObservation) -> Optional[bool]:
    """该腿的写操作是否被服务端**采纳**（三态 True/False/None=判不了）。

    复用 ``business_invariants._accepted`` 作**基线**（status≥400 / success_indicator
    语义），但**回显优先**：``_accepted`` 的内建顺序是「success_indicator=False 先于
    echo 检查」，这对「金额被采纳」类不变量是对的（拒绝语义必须压过回显），
    但对「归属写」会误判 —— 例如响应 ``{"status":"updated","note":"<写入值>"}``
    里 ``status=updated`` 不在通用成功语义集合内 ⇒ success_indicator=False ⇒
    ``_accepted`` 判「未采纳」，而正文**明确回显了写入值**（采纳的直接观测）。

    口径（全部来自观测，无布尔断言）：
      · status ≤ 0                ⇒ None（没拿到响应，判不了）
      · status ≥ 400               ⇒ False（传输层拒绝）
      · 正文回显了写入值           ⇒ True（采纳的直接观测）
        但同时含拒绝措辞            ⇒ None（语义冲突，判不了 —— 不猜）
      · 其余                        ⇒ 沿用 ``_accepted`` 的基线结论
    """
    from vulnclaw.core.business_invariants import Leg

    probe_leg = Leg(
        label=leg.leg,
        method="GET",
        url="",
        status=int(leg.status or 0),
        body=str(leg.body or ""),
        headers=dict(leg.headers or {}),
        identity=leg.identity,
        purpose=leg.leg,
    )
    try:
        base = _accepted(probe_leg)
    except Exception:  # noqa: BLE001 - 判定绝不冒泡
        base = None
    echoed = _leg_echoes(leg)
    if echoed:
        if _reject_wording(leg.body):
            return None       # 回显 + 拒绝措辞 = 语义冲突，判不了
        return True
    if base is None:
        return None
    return bool(base)


def _leg_echoes(leg: LegObservation) -> bool:
    """该腿的响应是否回显了期望值（**复用** ``business_invariants._echoes``）。"""
    if leg.echo_value is None:
        return False
    from vulnclaw.core.business_invariants import Leg

    probe_leg = Leg(
        label=leg.leg,
        method="POST",
        url="",
        status=int(leg.status or 0),
        body=str(leg.body or ""),
        headers=dict(leg.headers or {}),
        identity=leg.identity,
        purpose=leg.leg,
    )
    try:
        return bool(_echoes(probe_leg, leg.echo_value))
    except Exception:  # noqa: BLE001
        return False


def _observed_markers(leg: LegObservation) -> Dict[str, str]:
    """该腿的私有标记：优先用调用方传入的 ``markers``，否则自行补算。"""
    if leg.markers:
        return dict(leg.markers)
    return private_markers_of(leg.body)


# ============================================================
# 4) 判定核心（纯函数）
# ============================================================

def _summarize_leg(leg: LegObservation) -> Dict[str, Any]:
    """逐腿摘要（报告要能核对「哪条腿、谁、什么观测」）。"""
    return {
        "leg": leg.leg,
        "identity": leg.identity,
        "identity_kind": leg.identity_kind,
        "resource_id": leg.resource_id,
        "resource_owner": leg.resource_owner,
        "owner_source": leg.owner_source,
        "status": int(leg.status or 0),
        "markers": sorted(_observed_markers(leg)),
        "body_fingerprint": body_fingerprint(leg.body),
        "echo_value": leg.echo_value,
        "echoed": _leg_echoes(leg),
        "reject_wording": _reject_wording(leg.body),
    }


def _pick(legs: Sequence[LegObservation], leg_name: str) -> Optional[LegObservation]:
    for lg in legs or ():
        if str(getattr(lg, "leg", "") or "") == leg_name:
            return lg
    return None


def _leg_satisfied(leg: Optional[LegObservation], *, want: str) -> Tuple[bool, str]:
    """单腿是否成立。

    ``want`` ∈ {``read_private`` / ``write_rejected`` / ``write_accepted``}。

    判定口径（全部来自观测，无布尔断言）：
      * read_private：status 有效（>0）、非 4xx/5xx、且正文命中私有标记
        （「匿名可读到私有资源」的可复现观测）。
      * write_rejected：status 有效，且**未被采纳**：4xx/5xx，或 success 语义为
        False，或响应含拒绝措辞。
      * write_accepted：status 有效，且**被采纳**：success 语义为 True，或
        回显了期望写入值。
    """
    if leg is None:
        return False, "该腿无观测数据"
    status = int(leg.status or 0)
    if status <= 0:
        return False, "该腿未取得有效响应（status=0）"
    accepted = _leg_accepted(leg)
    if want == "read_private":
        if status >= 400:
            return False, "读腿被拒（status=%d）" % status
        markers = _observed_markers(leg)
        if not markers:
            return False, "读腿未命中私有标记（公开壳/无私有数据）"
        return True, "匿名读到私有标记 %s" % sorted(markers)
    if want == "write_rejected":
        if accepted is True:
            return False, "写未被拒绝：服务端采纳了该次写入（status=%d）" % status
        if accepted is False:
            return True, "写被拒（status=%d，未被采纳）" % status
        # accepted is None ⇒ 判不了
        if _reject_wording(leg.body):
            return True, "写被拒（响应含拒绝措辞，status=%d）" % status
        return False, "写腿无成功语义字段，判不了是否被拒（status=%d）" % status
    if want == "write_accepted":
        if accepted is False:
            return False, "写未被采纳（status=%d）" % status
        if accepted is True:
            return True, "写被采纳（status=%d）" % status
        return False, "写腿无成功语义字段，判不了是否成功（status=%d）" % status
    return False, "未知判定要求：%s" % want


def evaluate_four_legs(legs: Sequence[LegObservation]) -> Verdict:
    """四条腿判定（**纯函数**：零网络、零 session、零全局状态）。

    参数
    ----
    legs: 四条腿的观测数据（顺序不限，缺哪条由函数自己识别）。

    返回
    ----
    :class:`Verdict`

        ``reportable=True`` 的**充要条件**（四条腿齐备且各自成立）：

        ① ``anon_read``        匿名读命中私有标记（可观测）；
        ② ``low_write_own``    低权写该 id 被拒（可观测）；
        ③ ``high_write_own``   高权写同一 id 成功（可观测）；
        ④ ``low_write_high``   低权写**高权拥有**的 id 也被拒（可观测）。

        任何一条缺失或不成立 ⇒ ``reportable=False``，
        ``missing_legs`` 指明缺哪条，``disposition='candidate_only'``（只记候选）。

    为什么 ④ 是必要条件（而不是加分项）
    ----------------------------------
    ② 与 ④ 构成**同族行为一致对照**：正确分层的访问控制系统对「低权写低权可见的
    资源」和「低权写高权的资源」会给出**一致的拒绝**。若 ④ 缺席，我们无法区分
    「这个系统只是有权限分层」与「归属边界被突破」——按设计文档 :179 的口径，
    此时**只记候选**。
    """
    legs = list(legs or ())
    missing: List[str] = []
    reasons: List[str] = []
    summary: Dict[str, Any] = {}

    # ---- 逐腿判定 ----
    lg_anon = _pick(legs, LEG_ANON_READ)
    lg_low_own = _pick(legs, LEG_LOW_WRITE_OWN)
    lg_high_own = _pick(legs, LEG_HIGH_WRITE_OWN)
    lg_low_high = _pick(legs, LEG_LOW_WRITE_HIGH)

    checks = (
        (LEG_ANON_READ, lg_anon, "read_private"),
        (LEG_LOW_WRITE_OWN, lg_low_own, "write_rejected"),
        (LEG_HIGH_WRITE_OWN, lg_high_own, "write_accepted"),
        (LEG_LOW_WRITE_HIGH, lg_low_high, "write_rejected"),
    )
    ok: Dict[str, bool] = {}
    for name, lg, want in checks:
        good, why = _leg_satisfied(lg, want=want)
        ok[name] = good
        summary[name] = _summarize_leg(lg) if lg is not None else {"leg": name, "status": 0,
                                                                    "present": False}
        summary[name]["satisfied"] = good
        summary[name]["basis"] = why
        if not good:
            missing.append(name)
            reasons.append("[%s] %s" % (name, why))

    # ---- 归属可判定性（第 ④ 条的前提）----
    owners = {str(lg.resource_owner or "") for lg in (lg_low_high,) if lg is not None}
    owner_declared = bool(owners and next(iter(owners)))
    if lg_low_high is not None and not owner_declared:
        missing.append(LEG_LOW_WRITE_HIGH)
        reasons.append("[%s] 资源归属不可判定（resource_owner 为空）："
                       "无法证明低权写的是高权拥有的资源" % LEG_LOW_WRITE_HIGH)

    # ---- 同族一致性：② 与 ④ 必须是**同一个低权身份**（同族 = 同请求者，不同归属资源）----
    # 设计文档 :179 的「同族行为一致对照」：同一个低权身份，写低权可见的资源被拒、
    # 写高权拥有的资源**也**被拒 ⇒ 判别的是**归属**，不是身份等级。
    # 若②/④ 用了不同身份 ⇒ 不是同族对照；若是匿名身份 ⇒ 那是另一条腿的语义。
    if lg_low_own is not None and lg_low_high is not None:
        kind_own = str(lg_low_own.identity_kind or "")
        kind_high = str(lg_low_high.identity_kind or "")
        if kind_own and kind_high and kind_own != kind_high:
            if LEG_LOW_WRITE_HIGH not in missing:
                missing.append(LEG_LOW_WRITE_HIGH)
            reasons.append("[family] 第②/④条身份类别不同（%s vs %s）："
                           "缺同族行为一致对照" % (kind_own, kind_high))
        if kind_own in ("anon", "high"):
            if LEG_LOW_WRITE_HIGH not in missing:
                missing.append(LEG_LOW_WRITE_HIGH)
            reasons.append("[family] 第④条的身份类别是 %s：必须是低权身份" % kind_own)

    # ---- 被拒的目标不得是请求者自己的资源（否则是别的缺陷，不是归属越界）----
    for nm, lg in ((LEG_LOW_WRITE_OWN, lg_low_own), (LEG_LOW_WRITE_HIGH, lg_low_high)):
        if lg is None:
            continue
        owner = str(lg.resource_owner or "")
        requester = str(lg.identity or "")
        if owner and requester and owner == requester:
            if nm not in missing:
                missing.append(nm)
            reasons.append("[ownership] 第%s条被拒的资源归属于请求者自己（%s）："
                           "拒绝原因不是归属越界" % (nm, owner))

    # ---- 资源一致性：②③ 必须作用于**同一**资源；④ 必须作用于**另一个**资源 ----
    # ② 与 ③ 是「同一 id 的两个身份写入」⇒ 必须同资源，否则无法做归属对照。
    if lg_low_own is not None and lg_high_own is not None:
        id_own = str(lg_low_own.resource_id or "")
        id_high = str(lg_high_own.resource_id or "")
        if id_own and id_high and id_own != id_high:
            for nm in (LEG_LOW_WRITE_OWN, LEG_HIGH_WRITE_OWN):
                if nm not in missing:
                    missing.append(nm)
            reasons.append("[consistency] 第②/③条作用于不同资源 id（%s vs %s）："
                           "无法做同资源对照" % (id_own, id_high))
    # ④ 必须是**另一个**资源（归属已知的、高权拥有的那个），否则它是②的重放。
    if lg_low_own is not None and lg_low_high is not None:
        id_own = str(lg_low_own.resource_id or "")
        id_high = str(lg_low_high.resource_id or "")
        if id_own and id_high and id_own == id_high:
            if LEG_LOW_WRITE_HIGH not in missing:
                missing.append(LEG_LOW_WRITE_HIGH)
            reasons.append("[consistency] 第④条与第②条作用于同一资源 id（%s）："
                           "第④条必须是「另一个归属已知的资源」，否则无对照意义" % id_own)

    # ---- 证据三元组：资源归属 / 请求身份 / 结果变化 ----
    triple = _build_evidence_triple(lg_anon, lg_low_own, lg_high_own, lg_low_high)

    reportable = (not missing) and _triple_complete(triple)

    if reportable:
        reason = (
            "四条腿齐备：① 匿名读到私有标记资源；② 低权写该 id 被拒；"
            "③ 高权写同一 id 成功；④ 低权写高权拥有的资源同样被拒 —— "
            "②/④ 同族一致，判别的是资源归属而非身份等级，越权归属边界被突破。"
        )
        return Verdict(
            reportable=True,
            reason=reason,
            missing_legs=[],
            evidence_triple=triple,
            status="violated",
            disposition="finding",
            legs=summary,
        )

    if missing:
        reason = ("四条腿未齐备，只记候选不报 finding：缺 %s。%s"
                  % (", ".join(missing), " ".join(reasons)))
    else:
        reason = ("四条腿齐备但证据三元组不完整，只记候选不报 finding：%s"
                  % " ".join(reasons) or "证据三元组缺字段")

    return Verdict(
        reportable=False,
        reason=reason,
        missing_legs=missing,
        evidence_triple=triple,
        status="held" if ok.get(LEG_ANON_READ) else "inconclusive",
        disposition=CANDIDATE_ONLY,
        legs=summary,
    )


def _build_evidence_triple(
    lg_anon: Optional[LegObservation],
    lg_low_own: Optional[LegObservation],
    lg_high_own: Optional[LegObservation],
    lg_low_high: Optional[LegObservation],
) -> Dict[str, Any]:
    """证据三元组：资源归属 / 请求身份 / 结果变化。

    设计文档 :181/:301 要求证据必须含这三项。三个键固定为中文标签，便于
    报告层直接渲染；每个键的值都来自**观测**，不是断言。
    """
    owner = ""
    owner_source = ""
    # 优先取第④条的资源归属 —— 那是「高权拥有的资源」，是整套证明的归属基准。
    # 第④条**在场但归属为空** ⇒ 归属不可判定 ⇒ 三元组不完整（不得用别的腿的归属
    # 顶替，那会把「归属未知」粉饰成「归属已知」）。
    #
    # ⚠️ 2026-10-25 lead 修正：原实现在这里有一条「④ 归属为空 ⇒ 从 ②/③/① 借一个」
    # 的兜底，**与上面这段注释自相矛盾** —— 注释说"不得顶替"，代码却顶替了，
    # 导致「归属未知」被粉饰成「归属已知」而 reportable 仍为 True。
    # 归属是这套证明的**核心判据**（判别的是归属，不是身份等级），
    # 借来的归属证明不了任何东西 ⇒ 这里只认第④条的归属。
    if lg_low_high is not None:
        owner = str(lg_low_high.resource_owner or "")
        owner_source = str(lg_low_high.owner_source or "")

    identities: List[Dict[str, Any]] = []
    for lg in (lg_anon, lg_low_own, lg_high_own, lg_low_high):
        if lg is None:
            continue
        identities.append({
            "leg": lg.leg,
            "identity": lg.identity,
            "identity_kind": lg.identity_kind,
            "status": int(lg.status or 0),
            "body_fingerprint": body_fingerprint(lg.body),
        })

    changes: List[Dict[str, Any]] = []
    if lg_low_own is not None and lg_high_own is not None:
        changes.append({
            "pair": "%s→%s" % (lg_low_own.identity or "low", lg_high_own.identity or "high"),
            "same_resource": str(lg_low_own.resource_id or "") == str(lg_high_own.resource_id or ""),
            "resource_id": lg_high_own.resource_id or lg_low_own.resource_id,
            "low_status": int(lg_low_own.status or 0),
            "high_status": int(lg_high_own.status or 0),
            "low_body_fingerprint": body_fingerprint(lg_low_own.body),
            "high_body_fingerprint": body_fingerprint(lg_high_own.body),
            "delta": _result_delta(lg_low_own, lg_high_own),
        })
    if lg_low_own is not None and lg_low_high is not None:
        changes.append({
            "pair": "%s→%s" % (lg_low_own.identity or "low", lg_low_high.identity or "low"),
            "same_resource": str(lg_low_own.resource_id or "") == str(lg_low_high.resource_id or ""),
            "resource_id": lg_low_high.resource_id or lg_low_own.resource_id,
            "low_status": int(lg_low_own.status or 0),
            "high_status": int(lg_low_high.status or 0),
            "low_body_fingerprint": body_fingerprint(lg_low_own.body),
            "high_body_fingerprint": body_fingerprint(lg_low_high.body),
            "delta": _result_delta(lg_low_own, lg_low_high),
        })

    return {
        "资源归属": owner,
        "资源归属来源": owner_source,
        "请求身份": identities,
        "结果变化": changes,
    }


def _result_delta(a: LegObservation, b: LegObservation) -> Dict[str, Any]:
    """两次写请求之间的**可复现结果差异**（状态码/体指纹/采纳与否）。"""
    acc_a = _leg_accepted(a)
    acc_b = _leg_accepted(b)
    return {
        "status_changed": int(a.status or 0) != int(b.status or 0),
        "body_changed": body_fingerprint(a.body) != body_fingerprint(b.body),
        "a_accepted": acc_a,
        "b_accepted": acc_b,
        "a_reject_wording": _reject_wording(a.body),
        "b_reject_wording": _reject_wording(b.body),
    }


def _triple_complete(triple: Mapping[str, Any]) -> bool:
    """三元组三个键都必须非空（资源归属 / 请求身份 / 结果变化）。

    缺任何一项 ⇒ 不得产出 finding（证据不完整 ⇒ 只记候选）。
    """
    owner = str(triple.get("资源归属") or "").strip()
    identities = triple.get("请求身份") or []
    changes = triple.get("结果变化") or []
    return bool(owner) and bool(identities) and bool(changes)
