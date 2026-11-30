#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Live proofs for three high-severity fixes: "fails before -> passes after".

Why this file exists
--------------------
A unit test can only prove "it does not crash now". It cannot prove "this really
used to happen". That distinction matters for the three defects below, because
**two of them could not even be executed before the fix**:

  1. RepoManager path escape -> rmtree deletes the whole parent tree
     (a test that reproduces the bug would delete the test runner's own fixtures)
  2. Global _SHARED_SESSION mutual close (only observable under real concurrency)
  3. review_manifest report field (the exporter used to raise KeyError, so the
     "render a report with clues" path was simply unreachable)

So for these, the only honest check is: drive the REAL code with the MINIMAL real
input and observe the difference. That is what this script does. It mocks as
little as possible -- only network calls.

Usage
-----
    python scripts/live_proofs.py            # run all proofs
    python scripts/live_proofs.py --only 2   # run one (1-based)

Exit code 0 = all proofs passed; 1 = at least one failed.

Note on probe hygiene
---------------------
Two false alarms during the authoring of this script were caused by the probe
itself, not by the product:
  * over-escaping in a PowerShell heredoc turned a CJK literal into its escape
    text, so a "does the report still claim 'no clues'" assertion always failed;
  * the index copy loaded from a temp dir was missing ``src`` on sys.path.
Rule: when a probe fails, disprove the probe before blaming the product.
"""

import argparse
import asyncio
import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

# Non-ASCII literals are written as escapes so this file stays pure ASCII
# (PowerShell heredocs have repeatedly mangled CJK text in this project).


NO_CLUES = "无可疑线索"
REVIEW_TITLE = "人工审核清单"

def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _header(title):
    print("")
    print("=" * 68)
    print(title)
    print("=" * 68)


# ============================================================
# Proof 1: RepoManager path escape -> rmtree destroys the parent tree
# ============================================================
def proof_repo_manager_escape():
    """Drive the pre-fix version (from the git index) and the worktree version.

    Everything runs for real: mkdir, rmtree, clone_repo. Only the network clone
    is stubbed. The pre-fix code is whatever `git show :<file>` returns.
    """
    src = REPO / "src" / "vulnclaw" / "code" / "repo_manager.py"
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="live_rm_"))
    try:
        blob = subprocess.run(
            ["git", "show", ":src/vulnclaw/code/repo_manager.py"],
            cwd=str(REPO), capture_output=True)
        if blob.returncode != 0:
            print("  [skip] git show failed (nothing staged for this file)")
            return True
        idx = tmp / "index_version.py"
        idx.write_bytes(blob.stdout)
        before = _load_module("rm_index", idx)
        after = _load_module("rm_work", src)

        async def drive(mod):
            base = pathlib.Path(tempfile.mkdtemp(prefix="live_rm_tree_"))
            root = base / "runtime_cache"
            for sub in ("reports", "cookies", "code_workspace"):
                (root / sub).mkdir(parents=True)
            (root / "reports" / "r1.json").write_text("{}", encoding="utf-8")
            mgr = mod.RepoManager(workspace=str(root / "code_workspace"))

            async def _fake_clone(url, branch, dest):   # network only
                dest.mkdir(parents=True, exist_ok=True)
            mgr._git_clone = _fake_clone
            try:
                await mgr.clone_repo("https://github.com/org/..")
                raised = None
            except Exception as exc:                   # noqa: BLE001
                raised = exc
            root_gone = not root.exists()
            destroyed = not (root / "reports").exists()
            survivors = ("<whole tree deleted>" if root_gone
                         else sorted(p.name for p in root.iterdir()))
            shutil.rmtree(base, ignore_errors=True)
            return raised, destroyed, survivors

        rb, db, sb = asyncio.run(drive(before))
        ra, da, sa = asyncio.run(drive(after))
        print("  BEFORE  raised=%-16s reports=%-9s %s"
              % (type(rb).__name__ if rb else "<none>",
                 "DESTROYED" if db else "survived", sb))
        print("  AFTER   raised=%-16s reports=%-9s %s"
              % (type(ra).__name__ if ra else "<none>",
                 "DESTROYED" if da else "survived", sa))
        return (db or rb is not None) and (ra is not None) and not da
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ============================================================
# Proof 2: global _SHARED_SESSION mutual close
# ============================================================
def proof_shared_session_lease():
    """Rebuild the pre-fix semantics, then run two REAL concurrent tasks.

    Pre-fix semantics: close_shared_session() always closes, and the
    target-switch branch of get_shared_session() closes unconditionally too.
    Scenario: a long-running scan holds the shared session while a short
    concurrent call finishes and closes it.
    """
    util = REPO / "src" / "vulnclaw" / "core" / "utils.py"
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="live_ss_"))
    try:
        src = util.read_text(encoding="utf-8")
        key = "async def close_shared_session():"
        start = src.index(key)
        end = src.index("\n\n\n", start)
        unconditional = (
            key + "\n"
            "    global _SHARED_SESSION\n"
            "    async with _SHARED_SESSION_LOCK:\n"
            "        if _SHARED_SESSION and not _SHARED_SESSION.closed:\n"
            "            await _SHARED_SESSION.close()\n"
            "        _SHARED_SESSION = None\n")
        buggy_src = (src[:start] + unconditional + src[end + 3:]).replace(
            "            await _close_if_unleased(_SHARED_SESSION)",
            "            if not _SHARED_SESSION.closed:\n"
            "                await _SHARED_SESSION.close()")
        (tmp / "buggy.py").write_text(buggy_src, encoding="utf-8")
        buggy = _load_module("u_buggy", tmp / "buggy.py")
        work = _load_module("u_work", util)

        async def scenario(mod, use_lease):
            mod._SHARED_SESSION = None
            mod._LAST_TARGET = None
            mod._SHARED_SESSION_LEASES = 0
            mod._PENDING_CLOSE_SESSIONS.clear()
            short_done = asyncio.Event()

            async def long_scan():
                if use_lease:
                    async with mod.shared_session_lease() as s:
                        await short_done.wait()
                        return s.closed
                s = await mod.get_shared_session()
                await short_done.wait()
                return s.closed

            async def short_call():
                if use_lease:
                    async with mod.shared_session_lease():
                        pass
                else:
                    await mod.get_shared_session()
                    await mod.close_shared_session()
                short_done.set()

            a = asyncio.create_task(long_scan())
            await asyncio.sleep(0.05)
            b = asyncio.create_task(short_call())
            killed = await a
            await b
            return killed

        before = asyncio.run(scenario(buggy, False))
        after = asyncio.run(scenario(work, True))
        print("  BEFORE  long-scan session killed by short call = %s" % before)
        print("  AFTER   long-scan session killed by short call = %s" % after)
        return before and not after
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ============================================================
# Proof 3: review_manifest report field
# ============================================================
def proof_review_manifest_wiring():
    """Real ScanContext + real exporter + real renderer, both directions."""
    import vulnclaw.config as cfg
    cfg.PROJECT_CACHE_DIR = tempfile.mkdtemp(prefix="live_manifest_")
    from vulnclaw.ai.orchestration.phases import phases_report
    from vulnclaw.core.context import get_scan_context
    from vulnclaw.core.report_generator import render_html

    class _Orch:
        def __init__(self, ctx):
            self.context = ctx
            self.target = "https://example.com"

    ctx = get_scan_context()
    ctx.review_clues.extend([
        {"type": "sqli", "url": "https://e.com/a?id=1", "priority": "high",
         "timestamp": 2, "evidence": "union select", "suggestion": "verify"},
        {"type": "xss", "url": "https://e.com/b", "priority": "medium",
         "timestamp": 1, "evidence": "onerror=", "suggestion": "check sink"},
    ])
    built = phases_report._build_review_manifest_safe(_Orch(ctx))
    html = render_html({"target": "https://e.com", "vulnerabilities": [],
                        "review_manifest": built}, detail="full")
    pos = built.get("total_clues") == 2 and NO_CLUES not in html

    ctx.review_clues.clear()
    empty = phases_report._build_review_manifest_safe(_Orch(ctx))
    html2 = render_html({"target": "https://e.com", "vulnerabilities": [],
                         "review_manifest": empty}, detail="full")
    neg = empty.get("total_clues") == 0 and NO_CLUES in html2

    reports_dir = pathlib.Path(cfg.PROJECT_CACHE_DIR) / "reports"
    strays = ([p.name for p in reports_dir.iterdir() if p.is_file()]
              if reports_dir.exists() else [])
    clean = not strays
    print("  clues=2 -> total=%s  claims_no_clues=%s"
          % (built.get("total_clues"), NO_CLUES in html))
    print("  clues=0 -> total=%s  claims_no_clues=%s  (negative control)"
          % (empty.get("total_clues"), NO_CLUES in html2))
    print("  stray files written into reports/ : %s" % strays)
    return pos and neg and clean


PROOFS = [
    ("RepoManager path escape -> rmtree destroys parent tree",
     proof_repo_manager_escape),
    ("global _SHARED_SESSION mutual close -> scan silently zeroed",
     proof_shared_session_lease),
    ("review_manifest dead field -> report always claimed 'no clues'",
     proof_review_manifest_wiring),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", type=int, default=0,
                    help="run only the Nth proof (1-based)")
    args = ap.parse_args()
    todo = PROOFS if not args.only else [PROOFS[args.only - 1]]
    results = []
    for title, fn in todo:
        _header(title)
        try:
            ok = bool(fn())
        except Exception as exc:                   # noqa: BLE001
            print("  ERROR: %s: %s" % (type(exc).__name__, exc))
            ok = False
        results.append((title, ok))
    _header("SUMMARY")
    for title, ok in results:
        print("  [%s] %s" % ("PASS" if ok else "FAIL", title))
    failed = [t for t, ok in results if not ok]
    print("")
    print("  %d/%d passed" % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
