"""SIEM 导出旁路出口（清单 #4 深度收尾）。

口径来源：docs/FINDING_SCHEMA.md（§9 工具背书词汇表：judged_by 闭集
tool:<name> / builtin:<engine>——本模块**原样透传**，不做任何词汇
转换；词汇收敛由 tests/test_tool_wiring_regressions 的闭集守卫负责）。

四格式：
- CSV：SCHEMA_MAP 固定列（evidence 截断 500 字符）
- JSONL：逐行完整字段 + export_meta（exported_at/source/row）
- CEF：极简摘要行（CEF:0 + 7 段头 + extension 关键字段）
- STIX：STIX 2.1 bundle（Indicator per finding；judged_by → x_judged_by
  custom property；stix2 为 full extras 可选依赖，缺装抛可观测错误）

fail-safe：空 findings ⇒ 合法空产物（CSV 仅表头 / JSONL 空文件 / CEF 空文件）；
缺字段 ⇒ .get 兜底，绝不抛异常。
"""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

# FINDING_SCHEMA 原生字段 -> SIEM CSV 列（固定顺序）
SCHEMA_MAP: Dict[str, str] = {
    "finding_id": "finding_id",
    "url": "url",
    "type": "type",
    "severity": "severity",
    "confidence": "confidence",
    "status": "status",
    "parameter": "parameter",
    "judged_by": "judged_by",
    "evidence": "evidence",
}
EVIDENCE_MAX = 500
_CEF_SEVERITY = {"critical": "10", "high": "9", "medium": "5", "low": "3", "info": "0"}

__all__ = ["SCHEMA_MAP", "EVIDENCE_MAX", "export_csv", "export_jsonl", "export_cef", "export_stix"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text[:EVIDENCE_MAX] if len(text) > EVIDENCE_MAX else text


def _row(finding: Dict[str, Any]) -> Dict[str, str]:
    return {col: _cell(finding.get(field, "")) for field, col in SCHEMA_MAP.items()}


def export_csv(findings: List[Dict[str, Any]], out_path) -> Path:
    out_path = Path(out_path)
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(SCHEMA_MAP.values()))
        writer.writeheader()
        writer.writerows(_row(f) for f in findings)
    return out_path


def export_jsonl(findings: List[Dict[str, Any]], out_path, source: str = "") -> Path:
    out_path = Path(out_path)
    ts = _now()
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        for i, finding in enumerate(findings, start=1):
            line = dict(finding)
            line["export_meta"] = {"exported_at": ts, "source": source, "row": i}
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
    return out_path


def _cef_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|").replace("\n", "\\n")


def export_cef(findings: List[Dict[str, Any]], out_path) -> Path:
    out_path = Path(out_path)
    lines = []
    for i, finding in enumerate(findings, start=1):
        severity = _CEF_SEVERITY.get(str(finding.get("severity", "")).lower(), "5")
        name = _cef_escape(str(finding.get("type", "unknown") or "unknown"))
        extension = " ".join([
            "url=" + _cef_escape(str(finding.get("url", ""))),
            "cs1=" + _cef_escape(str(finding.get("judged_by", ""))),
            "cs1Label=judged_by",
            "msg=" + _cef_escape(_cell(finding.get("evidence", ""))),
        ])
        lines.append("CEF:0|VulnClaw|vulnclaw|1.0|%s|%s|%s|%s" % (i, name, severity, extension))
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(("\n".join(lines) + "\n") if lines else "")
    return out_path


_STIX_CONFIDENCE = {"critical": 90, "high": 80, "medium": 50, "low": 30, "info": 10}


def _stix_escape(value: str) -> str:
    """STIX pattern 字符串字面量转义（反斜杠与单引号不转义会过不了 stix2 pattern 校验）。"""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stix_pattern(finding: Dict[str, Any]) -> str:
    """STIX pattern 简化映射：url(+parameter) -> network-traffic:dst_ref.value；
    无 url 时 file:name。语法以 stix2 库校验器可接受为准（探针实测）。"""
    url = str(finding.get("url") or "").strip()
    parameter = str(finding.get("parameter") or "").strip()
    if url:
        target = url
        if parameter:
            target = url + ("&" if "?" in url else "?") + parameter
        return "[network-traffic:dst_ref.value = '%s']" % _stix_escape(target)
    name = str(finding.get("file") or "").strip()
    return "[file:name = '%s']" % _stix_escape(name or "unknown")


def _stix_confidence(value: Any) -> int:
    """severity 词 -> STIX confidence（0-100 整数）；数值输入直接钳制。"""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return min(100, max(0, int(value)))
    return _STIX_CONFIDENCE.get(str(value or "").strip().lower(), 50)


def export_stix(findings: List[Dict[str, Any]], out_path) -> Path:
    """导出 STIX 2.1 bundle（每个 finding 一个 Indicator），输出 JSON 文件。

    - pattern：见 _stix_pattern（stix2 3.0.2 校验器实测可接受）
    - labels = [type, severity]，confidence 由 severity 词映射（透传不做词汇转换）
    - description = evidence 截断 EVIDENCE_MAX（500）
    - judged_by 原样透传进 x_judged_by custom property（§9 闭集口径）
    - stix2 未安装：抛 RuntimeError 带安装指引（可观测，不静默降级）
    """
    try:
        import stix2
    except ImportError as exc:  # full extras 可选依赖，缺装要给出明确指引
        raise RuntimeError(
            "STIX 导出需要 stix2：pip install 'stix2==3.0.2'（或 pip install -e '.[full]'）"
        ) from exc

    indicators = []
    for finding in findings:
        ftype = str(finding.get("type") or "unknown")
        severity = str(finding.get("severity") or "unknown")
        indicators.append(stix2.Indicator(
            name="%s:%s" % (ftype, str(finding.get("url") or finding.get("file") or "unknown")),
            description=_cell(finding.get("evidence", "")),
            pattern=_stix_pattern(finding),
            pattern_type="stix",
            labels=[ftype, severity],
            confidence=_stix_confidence(finding.get("confidence")),
            valid_from=datetime.now(timezone.utc),
            custom_properties={"x_judged_by": str(finding.get("judged_by") or "")},
            allow_custom=True,
        ))
    bundle = stix2.Bundle(*indicators, allow_custom=True)
    out_path = Path(out_path)
    out_path.write_text(bundle.serialize(pretty=True) + "\n", encoding="utf-8")
    return out_path
