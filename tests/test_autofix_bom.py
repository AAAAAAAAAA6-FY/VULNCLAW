# -*- coding: utf-8 -*-
"""BOM tolerance for the autofix report reader (2026-10-04).

Found by E2E: a report JSON carrying a UTF-8 BOM made json.load raise
"Unexpected UTF-8 BOM", and the reader degraded to an EMPTY report, so the
CLI printed "plan=0 patches=0" -- which reads as "nothing to fix" rather than
"the file never loaded". Many JSON toolchains and Windows shells emit BOMs.

Deliberate asymmetry (do not "unify" it): the SOURCE reader in
core/autofix.py still uses plain utf-8. A BOM in source code is meaningful
(encodings are often signalled that way), and reading it with utf-8-sig would
STRIP it, so --apply could damage the user's encoding convention.
"""
import json

from vulnclaw.core.autofix import main

REPORT = {"vulnerabilities": [
    {"type": "SQLi", "severity": "High", "url": "http://t/a?id=1", "evidence": "x"}]}


def _write_both(tmp_path):
    raw = json.dumps(REPORT, ensure_ascii=False).encode("utf-8")
    plain, bom = tmp_path / "plain.json", tmp_path / "bom.json"
    plain.write_bytes(raw)
    bom.write_bytes(b"\xef\xbb\xbf" + raw)
    return plain, bom


def _run(path, out):
    try:
        main(["--report", str(path), "--out-dir", str(out)])
    except SystemExit:
        pass
    f = out / "autofix_manifest.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None


def test_bom_report_is_not_silently_empty(tmp_path):
    _, bom = _write_both(tmp_path)
    m = _run(bom, tmp_path / "o1")
    assert m, ("BOM report produced no manifest -- the report was not loaded, "
               "and the CLI reports plan=0 which reads as 'nothing to fix'")
    assert len(m.get("patches") or m.get("items") or []) >= 1, m


def test_plain_and_bom_yield_same_manifest(tmp_path):
    """涓や唤 manifest 鐨?*鍐呭**蹇呴』涓€鑷淬€?
    娉ㄦ剰锛氫笉鑳界洿鎺ユ暣浠?JSON 鐩哥瓑鈥斺€攎anifest 閲岀殑 `patches` / `plan[].patch_file`
    鏄?*缁濆璺緞**锛屼袱娆¤緭鍑虹洰褰曚笉鍚屽繀鐒朵笉绛夛紙瀹炴祴韪╄繃锛氬敮涓€宸紓灏辨槸
    `...\\o1\\...` vs `...\\o2\\...`锛夈€傛晠鎸塮inding 閫愭潯姣旇緝涓氬姟瀛楁銆?    """
    plain, bom = _write_both(tmp_path)
    a, b = _run(plain, tmp_path / "o2"), _run(bom, tmp_path / "o3")
    assert a is not None and b is not None
    assert len(a["plan"]) == len(b["plan"]) >= 1
    for x, y in zip(a["plan"], b["plan"]):
        for k in ("finding_id", "type", "severity", "tier", "confidence",
                  "suggestion_only"):
            assert x.get(k) == y.get(k), f"field {k} differs: {x} vs {y}"
    assert len(a["patches"]) == len(b["patches"]) >= 1
