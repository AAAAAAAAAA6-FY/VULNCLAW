"""资源生命周期追踪（业务逻辑的有状态探针基础）。

WHY（Opus 批评原话）：现有持久应用模型记的是「结构」不是「状态」——
它知道接口长什么样，不知道「这个优惠券 ID 已经被用过」。
业务逻辑检测要从无状态探针升级为有状态探针：知道自己之前做了什么，
再测重复做会怎样。

设计要点：
  · 落盘 _runtime_cache/persistence/resource_lifecycle.json（append-only 快照）
  · 跨扫描会话累积：同一 resource_id 被操作过 → 记录状态迁移轨迹
  · 幂等性候选自动产出：同一资源 + 同一操作已 USED 又出现新 APPLIED ⇒ 疑似
  · 任何异常 fail-open（绝不影响主扫描）
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["ResourceLifecycle", "ResourceStore", "get_store"]

LIFECYCLE_STATES: Tuple[str, ...] = (
    "CREATED", "APPLIED", "USED", "EXPIRED", "REJECTED",
)


@dataclass
class ResourceLifecycle:
    """单个业务资源的生命周期轨迹。"""

    resource_type: str                 # COUPON / ORDER / BALANCE / USER
    resource_id: str
    observed_states: List[str] = field(default_factory=list)
    transitions: List[Dict[str, Any]] = field(default_factory=list)
    invariant_candidates: List[str] = field(default_factory=list)
    last_seen: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ResourceLifecycle":
        return cls(
            resource_type=str(d.get("resource_type") or ""),
            resource_id=str(d.get("resource_id") or ""),
            observed_states=list(d.get("observed_states") or []),
            transitions=list(d.get("transitions") or []),
            invariant_candidates=list(d.get("invariant_candidates") or []),
            last_seen=float(d.get("last_seen") or 0.0),
        )


class ResourceStore:
    """生命周期台账：进程内 dict + 落盘 JSON（可注入路径）。"""

    def __init__(self, path: str = ""):
        self._path = path or os.path.join(
            "_runtime_cache", "persistence", "resource_lifecycle.json")
        self._resources: Dict[Tuple[str, str], ResourceLifecycle] = {}
        self._load()

    def _load(self) -> None:
        """读盘；坏文件/不存在一律空集（fail-open）。"""
        try:
            if not os.path.isfile(self._path):
                return
            with open(self._path, "r", encoding="utf-8", errors="replace") as fh:
                d = json.load(fh)
            for row in (d.get("resources") or []):
                if isinstance(row, dict):
                    lc = ResourceLifecycle.from_dict(row)
                    if lc.resource_id:
                        self._resources[(lc.resource_type, lc.resource_id)] = lc
        except Exception:  # noqa: BLE001 - [probe] Account read failure is considered as an empty account (first run)
            pass

    def _save(self) -> None:
        """落盘；失败只吞不抛。"""
        try:
            os.makedirs(os.path.dirname(self._path) or ".", exist_ok=True)
            payload = {
                "version": 1,
                "updated": time.time(),
                "resources": [lc.to_dict() for lc in self._resources.values()],
            }
            with open(self._path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
        except Exception:  # noqa: BLE001 - [cleanup] Resource account disk failure must not interrupt scanning
            pass

    def observe(self,
                resource_type: str,
                resource_id: str,
                state: str,
                request_fingerprint: str = "",
    ) -> Optional[str]:
        """记录一次观测，返回「疑似违反」的不变量描述（无违反返回 None）。

        判定规则（保守）：
          · 同一资源从 USED 再次回到 USED（第二次 USED）⇒ 一次性操作可重复
          · 同一资源从 USED 回到 CREATED/APPLIED（状态回退）⇒ 疑似重发放
        """
        if not resource_id or state not in LIFECYCLE_STATES:
            return None
        key = (str(resource_type or ""), str(resource_id))
        lc = self._resources.get(key)
        if lc is None:
            lc = ResourceLifecycle(resource_type=str(resource_type or ""),
                                   resource_id=str(resource_id))
            self._resources[key] = lc
        lc.last_seen = time.time()
        prev = lc.observed_states[-1] if lc.observed_states else ""
        lc.transitions.append({
            "ts": round(lc.last_seen, 3),
            "from": prev,
            "to": state,
            "request": str(request_fingerprint or "")[:200],
        })
        lc.observed_states.append(state)

        violation: Optional[str] = None
        if prev == "USED" and state == "USED":
            violation = ("同一资源 (%s) 从 USED 再次进入 USED：一次性操作未做幂等约束"
                         % str(resource_id)[:60])
        elif prev == "USED" and state in ("CREATED", "APPLIED"):
            violation = ("同一资源 (%s) 从 USED 回退到 %s：疑似重发放"
                         % (str(resource_id)[:60], state))
        if violation:
            lc.invariant_candidates.append(violation)
        self._save()
        return violation

    def get(self, resource_type: str, resource_id: str) -> Optional[ResourceLifecycle]:
        return self._resources.get((str(resource_type or ""), str(resource_id)))

    def violations(self) -> List[Dict[str, Any]]:
        """所有已标记的不变量违反。"""
        out: List[Dict[str, Any]] = []
        for lc in self._resources.values():
            for v in lc.invariant_candidates:
                out.append({
                    "resource_type": lc.resource_type,
                    "resource_id": lc.resource_id,
                    "violation": v,
                    "states": lc.observed_states[-10:],
                })
        return out

    def __len__(self) -> int:
        return len(self._resources)


STORE: ResourceStore = ResourceStore()


def get_store(path: str = "") -> ResourceStore:
    """取台账；传入 path 时换一个（测试隔离用）。"""
    if path:
        return ResourceStore(path)
    return STORE
