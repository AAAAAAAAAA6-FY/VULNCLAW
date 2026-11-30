#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Chinese-comment tooling for src/ (inventory / classify / apply / check).

Why: AGENTS.md rule 6 requires English-only comments. The stock is ~16k
Chinese comment lines across ~275 files, far too many for one manual pass,
so the cleanup is split into machine-checkable batches:

  inventory  -> JSON inventory of CJK comment tokens per file
  classify   -> split comments into "translate" (carries a reason/pitfall)
                and "delete" (plain narration) using marker keywords
  apply      -> apply a translation JSON map, then delete the remaining CJK
                comment tokens; rewrites files preserving CRLF/LF
  check      -> exit 1 when any CJK comment token remains under src/

Only real COMMENT tokens are touched (tokenize), so a hash sign inside a
string literal and CJK functional output (finding types, log messages,
evidence templates) are never modified.
"""
import argparse
import io
import json
import os
import re
import sys
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
CJK = re.compile(r"[\u4e00-\u9fff]")

# Comments carrying a reason / pitfall / constraint must be translated, not dropped.
KEEP_MARKERS = (
    "\u4e8b\u6545", "\u5751", "\u6ce8\u610f", "\u5fc5\u987b", "\u7981\u6b62", "\u539f\u56e0",
    "\u5426\u5219", "\u5386\u53f2", "\u66fe\u7ecf", "\u56de\u5f52", "\u5b88\u536b",
    "\u4e0d\u8981", "\u5207\u52ff", "\u98ce\u9669", "\u4f9d\u8d56", "\u524d\u63d0",
    "\u4e0d\u53d8\u91cf", "\u7ea6\u5b9a", "\u4fdd\u7559", "\u7981", "\u8b66\u544a",
    "\u5931\u8d25", "\u62a5\u9519", "\u8d85\u65f6", "\u987a\u5e8f", "\u5148\u540e",
    "\u786c\u7f16\u7801", "\u9ed8\u8ba4\u503c", "\u5951\u7ea6",
    "\u4e0d\u53ef\u80fd", "\u4e0d\u5f97",
)


def iter_py_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git")]
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def read_text(path):
    with io.open(path, "r", encoding="utf-8", newline="") as f:
        return f.read()


def write_text(path, text):
    with io.open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def collect_comments(text):
    """Return [(row, col_start, col_end, comment_text)] for CJK comments."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    out = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(norm).readline):
            if tok.type == tokenize.COMMENT and CJK.search(tok.string):
                out.append((tok.start[0], tok.start[1], tok.end[1], tok.string))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return out
    return out


def classify(comment_text):
    return any(m in comment_text for m in KEEP_MARKERS)


def cmd_inventory(args):
    files = {}
    total = 0
    for path in iter_py_files(SRC):
        text = read_text(path)
        cms = collect_comments(text)
        if not cms:
            continue
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        keep = [{"row": r, "text": t} for (r, _c0, _c1, t) in cms if classify(t)]
        drop = [{"row": r, "text": t} for (r, _c0, _c1, t) in cms if not classify(t)]
        files[rel] = {"total": len(cms), "translate": keep, "delete": drop}
        total += len(cms)
    payload = {"generated_by": "scripts/comment_i18n.py inventory", "total_comments": total,
               "file_count": len(files), "files": files}
    out = args.out or os.path.join(ROOT, "_runtime_cache", "tmp", "comment_inventory.json")
    d = os.path.dirname(out)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    with io.open(out, "w", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False, indent=1))
    print("INVENTORY_FILES=%d TOTAL_COMMENTS=%d OUT=%s" % (len(files), total, out))


def cmd_check(args):
    bad = []
    for path in iter_py_files(SRC):
        cms = collect_comments(read_text(path))
        if cms:
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            bad.append((rel, len(cms), cms[0][0]))
    if bad:
        print("CHECK_FAIL files=%d total=%d" % (len(bad), sum(b[1] for b in bad)))
        for rel, n, row in bad[:40]:
            print("  %s comments=%d first_line=%d" % (rel, n, row))
        sys.exit(1)
    print("CHECK_OK no_cjk_comments")


def _rewrite(text, repls):
    crlf = "\r\n" in text
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.split("\n")
    for row, cs, ce, new in sorted(repls, key=lambda x: (-x[0], -x[1])):
        idx = row - 1
        if idx < 0 or idx >= len(lines):
            continue
        line = lines[idx]
        if ce > len(line):
            continue
        lines[idx] = line[:cs] + new + line[ce:]
    # Drop the whole line when the comment was the only content on it,
    # otherwise the cleanup leaves thousands of blank lines behind.
    drop_rows = set()
    for row, cs, ce, new in repls:
        idx = row - 1
        if 0 <= idx < len(lines):
            line = lines[idx]
            if not new.strip() and line[:cs].strip() == "" and line[ce:].strip() == "":
                drop_rows.add(idx)
            else:
                lines[idx] = line.rstrip()
    if drop_rows:
        lines = [ln for i, ln in enumerate(lines) if i not in drop_rows]
    out = "\n".join(lines)
    if crlf:
        out = out.replace("\n", "\r\n")
    return out


_ORIGINAL_SNAPSHOT = {}


def cmd_apply(args):
    maps = {}
    for m in args.map:
        with io.open(m, "r", encoding="utf-8") as f:
            data = json.load(f)
        for rel, rows in data.items():
            maps.setdefault(rel, {}).update(rows)
    deleted_log = {}
    changed = 0
    global _ORIGINAL_SNAPSHOT
    _ORIGINAL_SNAPSHOT = {}
    for path in iter_py_files(SRC):
        text = read_text(path)
        _ORIGINAL_SNAPSHOT[os.path.relpath(path, ROOT).replace("\\", "/")] = text
        cms = collect_comments(text)
        if not cms:
            continue
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        tmap = maps.get(rel, {})
        repls = []
        for (row, cs, ce, ct) in cms:
            new = tmap.get(str(row))
            if new:
                repls.append((row, cs, ce, new))
            else:
                repls.append((row, cs, ce, ""))
                deleted_log.setdefault(rel, []).append({"row": row, "text": ct})
        new_text = _rewrite(text, repls)
        if new_text != text:
            write_text(path, new_text)
            changed += 1
    if deleted_log:
        logp = os.path.join(ROOT, "_runtime_cache", "tmp", "comment_deleted_log.json")
        d = os.path.dirname(logp)
        if d and not os.path.isdir(d):
            os.makedirs(d)
        with io.open(logp, "w", encoding="utf-8") as f:
            f.write(json.dumps(deleted_log, ensure_ascii=False, indent=1))
        n = sum(len(v) for v in deleted_log.values())
        print("DELETED_LOG lines=%d files=%d path=%s" % (n, len(deleted_log), logp))
    archive = {}
    for path in iter_py_files(SRC):
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        before = _ORIGINAL_SNAPSHOT.get(rel)
        if not before:
            continue
        for (row, _cs, _ce, ct) in collect_comments(before):
            archive.setdefault(rel, []).append({"row": row, "text": ct})
    if archive:
        apath = os.path.join(ROOT, "_runtime_cache", "tmp", "comment_cleanup_archive.json")
        d = os.path.dirname(apath)
        if d and not os.path.isdir(d):
            os.makedirs(d)
        with io.open(apath, "w", encoding="utf-8") as f:
            f.write(json.dumps(archive, ensure_ascii=False, indent=1))
        print("ARCHIVE lines=%d files=%d path=%s"
              % (sum(len(v) for v in archive.values()), len(archive), apath))
    print("APPLY_DONE files_changed=%d maps=%d" % (changed, len(maps)))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("inventory")
    p.add_argument("--out")
    p.set_defaults(func=cmd_inventory)
    p = sub.add_parser("check")
    p.set_defaults(func=cmd_check)
    p = sub.add_parser("apply")
    p.add_argument("--map", action="append", required=True)
    p.set_defaults(func=cmd_apply)
    args = ap.parse_args()
    if not getattr(args, "func", None):
        ap.print_help()
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    main()
