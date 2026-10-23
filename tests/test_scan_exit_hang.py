# -*- coding: utf-8 -*-
"""Scan-process exit-hang guard (2026-10-18, real Windows incident).

SYMPTOM
  scripts/ctf_benchmark.py spawns `scan.py scan`. The child writes the report,
  needs_review_*.md/.jsonl, the HTML/SARIF artifacts and the coverage ledger,
  then the LAST stdout line is the scan_main.py exit guard line
  "exit fallback: closed N leftover aiohttp sessions" -- and the process
  never exits; the outer harness can only kill it at the 1500s deadline.
  Archive evidence: both runs recorded seconds=1501.x and went silent for
  285s / 306s between that last log line and the kill.

ROOT CAUSE
  The last step of the finally block in
  scan_main._run_scan_with_exit_cleanup is compact_runtime_artifacts(...)
  (the "lossless merge on exit"). That function collects cold files through a
  broad glob (persistence/*) WITHOUT excluding the previous archive itself
  (archive.zip plus the archive.<timestamp>.zip roll packages). _zip_into then
  re-appends "the previous archive-of-archives" into the new archive with
  ZIP_DEFLATED recompression, so every round grows by the previous total size.
  Because that synchronous IO runs inside the event-loop teardown, py-spy
  catches the stack in shutil.copyfileobj <- zipfile.write <-
  _roll_if_oversize (measured: persistence/archive.zip reached 10.25 GB with
  15 roll packages of 7.18 GB each, C: free space 78G -> 7.7G) -- the process
  looks "hung" while it is actually stuck in that final bookkeeping step.

  THIS GUARD IS BEHAVIOURAL: it builds data that reproduces the self-eating
  archive and asserts
    1. the main archive contains no archive* entry (no nesting),
    2. the directory total does NOT grow across rounds (no snowball),
    3. the exit-time merge returns within a bounded time (join-based assert,
       never a sleep-poll).
"""

from __future__ import annotations

import os
import sys
import threading
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

#: Upper bound for the exit-time merge. The real incident ran it against a
#: >10 GB archive for minutes; here we allow generous slack (the passing
#: assertion costs <2s) so this only trips on an actual regression.
EXIT_BUDGET_S = 20.0

#: Cold-file mtime: 2020-01-01.
#: NOTE: 0/0 (1970) must NOT be used -- the ZIP format cannot store pre-1980
#: timestamps, so zipfile raises ValueError, _zip_into swallows it via
#: "except: pass", and the test silently degrades into "archived nothing".
COLD_TS = 1577836800


def _seed(base, payload_mb=4, db_files=3):
    """Create cold persistence files plus an archive that already has content.

    The pre-existing archive.zip is the essential part: it reproduces the
    "previous round already archived" state -- exactly the file that used to
    be swallowed into the next archive and start the snowball.
    """
    cold = base / "persistence"
    cold.mkdir(parents=True, exist_ok=True)
    for i in range(db_files):
        p = cold / ("http___127_0_0_1_%d_.db" % (18900 + i))
        p.write_bytes(os.urandom(1024 * 1024))
        os.utime(p, (COLD_TS, COLD_TS))
    archive = cold / "archive.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("PREV_ROUND_MARKER", "seeded by previous round")
        with z.open("prev_payload.bin", "w") as fh:
            for _ in range(payload_mb):
                fh.write(os.urandom(1 << 20))
    # The archive itself is cold as well: the exit-time merge uses
    # live_grace_s=60s while any previous-round archive is far older.
    os.utime(archive, (COLD_TS - 10, COLD_TS - 10))
    return cold


def _compact(base, budget_mb, keep):
    """Run one compaction against an isolated tree (never touches the real
    _runtime_cache).

    compact_runtime_artifacts() takes no base argument (it resolves the path
    from __file__), so the module-level _runtime_cache_dir() must be patched.
    """
    import vulnclaw.core.utils as u
    from vulnclaw.core.settings import settings as st

    orig_dir = u._runtime_cache_dir
    orig_mb = st.runtime_roll_max_mb
    orig_keep = st.runtime_roll_keep
    try:
        u._runtime_cache_dir = lambda: str(base)
        st.runtime_roll_max_mb = budget_mb
        st.runtime_roll_keep = keep
        return u.compact_runtime_artifacts(
            junk_max_age_h=0.0, keep_persistence=0,
            keep_cookies=1, live_grace_s=0.0,
        )
    finally:
        u._runtime_cache_dir = orig_dir
        st.runtime_roll_max_mb = orig_mb
        st.runtime_roll_keep = orig_keep


def _dir_bytes(d):
    return sum(p.stat().st_size for p in d.glob("*") if p.is_file())


class TestScanExitHang:
    """The exit-time merge must return within a bound and never eat itself."""

    def test_archive_never_ingests_itself(self, tmp_path):
        """The main archive must not contain archive* entries (self-nesting).

        Measured before the fix: archive.zip contained entries named
        archive.zip / archive.<ts>.zip, i.e. an archive of archives. This
        asserts CONTENT, not a source string, so any implementation that
        stops the nesting satisfies it.
        """
        base = tmp_path / "_runtime_cache"
        cold = _seed(base)

        _compact(base, 4096, 2)

        archive = cold / "archive.zip"
        assert archive.is_file(), "no main archive produced -> vacuous test"
        with zipfile.ZipFile(archive) as z:
            names = z.namelist()
        nested = [n for n in names if os.path.basename(n).startswith("archive")]
        assert not nested, (
            "main archive contains its own archive entries: %s\n"
            "  => self-nesting: every round re-writes the previous archive\n"
            "     into a new one and recompresses it\n"
            "  => size grows by the previous total each round (measured:\n"
            "     archive.zip 10.25 GB, 15 roll packages of 7.18 GB each,\n"
            "     C: free space 78G -> 7.7G)\n"
            "  => that synchronous IO runs in the exit cleanup, which is why\n"
            "     scan.py never exits after writing its report." % nested
        )

    def test_archive_size_does_not_grow_across_rounds(self, tmp_path):
        """Repeated compaction must not grow the directory total.

        Measured before the fix (controlled repro): 3.1 -> 6.3 -> 9.5 ->
        12.6 MB, linear growth; after the fix the total is constant. Asserting
        "round 2 total == round 1 total" is more robust than absolute sizes.
        """
        base = tmp_path / "_runtime_cache"
        cold = _seed(base)

        totals = []
        for _ in range(2):
            _compact(base, 0.0009, 2)   # tiny budget => forces a roll each round
            totals.append(_dir_bytes(cold))

        assert totals[1] == totals[0], (
            "archive total grows across rounds: %s\n"
            "  => the archive is eating itself (each round re-compresses the\n"
            "     previous archive into the new one)\n"
            "  => measured before the fix: 3.1/6.3/9.5/12.6 MB." % totals
        )

    def test_exit_cleanup_returns_within_budget(self, tmp_path):
        """The exit-time merge must return within a bounded wall time.

        The assertion uses Thread.join(timeout=...) -- blocking and bounded.
        A sleep-poll would be flaky (false green) on slow machines.
        """
        base = tmp_path / "_runtime_cache"
        _seed(base, payload_mb=6)

        result = {}

        def _run():
            try:
                result["out"] = _compact(base, 4096, 2)
            except BaseException as exc:        # noqa: BLE001 - asserted below
                result["exc"] = exc

        th = threading.Thread(target=_run, daemon=True, name="compact-watch")
        th.start()
        th.join(EXIT_BUDGET_S)

        assert not th.is_alive(), (
            "exit-time merge still running after %ss (thread alive)\n"
            "  => this is the cause of scan.py finishing all business logs\n"
            "     and then never exiting: the last step of the\n"
            "     _run_scan_with_exit_cleanup finally block blocks in sync zip\n"
            "     IO.\n"
            "  => in the incident it ran against a >10 GB archive and stayed\n"
            "     silent for 285-306s until the outer timeout killed it."
            % EXIT_BUDGET_S
        )
        assert "exc" not in result, "compaction raised: %r" % (result.get("exc"),)


if __name__ == "__main__":  # pragma: no cover
    import pytest

    sys.exit(pytest.main([__file__, "-v"]))
