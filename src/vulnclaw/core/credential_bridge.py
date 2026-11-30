"""P1-7 credential bridge: pure extraction of suspected credentials from findings.

从 finding 的 evidence/detail/url 字段中用正则提取疑似凭证：
password=/passwd=/token=/secret=/accessKey=、authorization: Bearer、
actuator env 的 key=value 形态（JSON / YAML / query 三种呈现都覆盖）。
占位符值（PLACEHOLDER/xxx/changeme/******）不收，按 value 去重。

纯函数：零网络、零 settings。
"""

from __future__ import annotations

import json
import re

__all__ = ["extract_credentials"]

# 占位符值（大小写不敏感），不算疑似凭证
_PLACEHOLDER_VALUES = frozenset({"placeholder", "xxx", "changeme", "******"})

# key=value 形态：覆盖 password / passwd / secret / token / accessKey
_KV_RE = re.compile(
    r"(?P<key>[A-Za-z0-9_.\-]*"
    r"(?:pass(?:word|wd)|secret|token|access[_-]?key)"
    r"[A-Za-z0-9_.\-]*)"
    r"[\"']?\s*[:=]\s*[\"']?"
    r"(?P<value>[^\s\"'&,;}]+)",
    re.IGNORECASE,
)

# authorization: Bearer <jwt>
_BEARER_RE = re.compile(
    r"authorization[\"']?\s*[:=]\s*[\"']?bearer\s+(?P<value>[A-Za-z0-9._\-]+)",
    re.IGNORECASE,
)

_TEXT_FIELDS = ("evidence", "detail", "url")
_MIN_VALUE_LEN = 2


def _kind_for(key: str) -> str:
    lowered = key.lower()
    if "access" in lowered and "key" in lowered:
        return "access_key"
    if "pass" in lowered:
        return "password"
    if "secret" in lowered:
        return "secret"
    return "token"


def _is_placeholder(value: str, key: str) -> bool:
    lowered = value.lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    tail = re.split(r"[-_.]", key)[-1]
    return lowered == tail.lower()


def _scan_text(text: str):
    """在一段文本上扫描，产出 (value, kind, key) 三元组。"""
    for match in _BEARER_RE.finditer(text):
        yield match.group("value"), "bearer", "authorization"
    for match in _KV_RE.finditer(text):
        key = match.group("key")
        yield match.group("value"), _kind_for(key), key


def _to_text(raw) -> str:
    if isinstance(raw, str):
        return raw
    try:
        return json.dumps(raw, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(raw)


def extract_credentials(findings: list[dict]) -> list[dict]:
    """从 findings 提取疑似凭证，按 value 去重（保留首次出现）。

    输出元素结构: {value, kind, source_url, source_type}
    非 dict 元素静默跳过；缺省 source_type 记为 "finding"。
    """
    results: list[dict] = []
    seen: set[str] = set()
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        source_url = str(finding.get("url") or "")
        source_type = str(finding.get("source_type") or "finding")
        for field in _TEXT_FIELDS:
            raw = finding.get(field)
            if not raw:
                continue
            for value, kind, key in _scan_text(_to_text(raw)):
                if len(value) < _MIN_VALUE_LEN:
                    continue
                if _is_placeholder(value, key):
                    continue
                if value in seen:
                    continue
                seen.add(value)
                results.append(
                    {
                        "value": value,
                        "kind": kind,
                        "source_url": source_url,
                        "source_type": source_type,
                    }
                )
    return results
