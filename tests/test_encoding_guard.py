# -*- coding: utf-8 -*-
"""Encoding guard: every text-mode ``open()`` must declare ``encoding=`` (2026-10-04).

Why: on Windows the default text encoding is the **locale** encoding (GBK on a
Simplified-Chinese machine), not UTF-8. The same code therefore behaves
differently on different machines: reading a UTF-8 file raises
``UnicodeDecodeError`` or yields mojibake, and writing Chinese produces a
corrupted file. Such failures only appear on *some* machines, which makes them
extremely hard to diagnose.

Measured current state (healthy): only 5 ``open()`` calls lack ``encoding=``,
and after manual review **4 were false positives** -- ``os.open`` /
``tarfile.open`` / ``zipfile.ZipFile.open`` are not the builtin ``open``; and
for ``open(path, "wb")`` the mode lives in ``args[1]``, not ``args[0]``
(the first draft of the scanner checked ``args[0]`` and mis-reported 18).
The single genuine case was the lock file in ``runners/scan_runner.py`` (fixed).
``code/graph.py`` reads user repo sources with
``encoding="utf-8", errors="replace"``, which is the right pattern.

This guard only blocks *newly added* violations; it does not restyle legacy code.
"""

import ast
import pathlib

SRC = pathlib.Path("src/vulnclaw")
_ARCHIVE_MODULES = {"zipfile", "tarfile"}
_KNOWN_NON_BUILTIN = {"tarfile", "zipfile", "os", "shutil", "io", "codecs"}


def _is_builtin_open(node, non_builtin=None) -> bool:
    """Is this ``open`` the **builtin**, i.e. governed by the encoding rule?

    2026-10-05: the receiver whitelist must also cover *instances* produced by
    the archive factories, not just the module names. ``zf = zipfile.ZipFile(...)
    ... zf.open(info)`` was misjudged as a builtin call: ``zf`` is a variable,
    not ``zipfile``, and it has **no mode argument** so ``_mode_of`` fell back to
    ``"r"`` — which does not contain ``"b"`` — landing in the offender list.
    The old comment said "a static heuristic cannot tell", so it was papered
    over with a ratchet baseline entry keyed by **line number**; when anyone
    inserted a line above it, the entry went stale and the guard failed in
    *both* directions at once (stale-baseline + new-offender).

    Fixing it at the source beats adding more baseline entries: a baseline
    keyed by line number is inherently fragile in a repo that edits code.
    """
    known = _KNOWN_NON_BUILTIN if non_builtin is None else non_builtin
    f = node.func
    if isinstance(f, ast.Name):
        return f.id == "open"
    if isinstance(f, ast.Attribute) and f.attr == "open":
        v = f.value
        if isinstance(v, ast.Name) and v.id in known:
            return False
        return True
    return False


def _archive_instances(tree):
    """Names bound to an archive-module object — via assignment **or** ``with``.

    Two binding forms occur in this repo and both must be covered:
      * ``zf = zipfile.ZipFile(...)``            (ast.Assign)
      * ``with zipfile.ZipFile(...) as zf:``     (ast.withitem)  <-- utils.py:2986

    Only a direct reference to a known archive module counts, so unrelated
    variables are not silently exempted.
    """
    names = set()

    def _from_factory(value):
        f = getattr(value, "func", None)
        return (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
                and f.value.id in _ARCHIVE_MODULES)

    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1:
            if isinstance(n.targets[0], ast.Name) and _from_factory(n.value):
                names.add(n.targets[0].id)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars is None:
                    continue
                vs = item.optional_vars
                targets = vs.elts if isinstance(vs, (ast.Tuple, ast.List)) else [vs]
                for t in targets:
                    if isinstance(t, ast.Name) and _from_factory(item.context_expr):
                        names.add(t.id)
    return names


def _mode_of(node) -> str:
    """Return the mode of an ``open()`` call. **The mode is usually ``args[1]``**
    (e.g. ``open(path, "rb")``) -- checking only ``args[0]`` yields false positives."""
    for a in node.args:
        if (isinstance(a, ast.Constant) and isinstance(a.value, str)
                and a.value and len(a.value) <= 3
                and all(c in "rwxab+tU" for c in a.value)):
            return a.value
    return "r"


def _find_offenders():
    bad = []
    for p in SRC.rglob("*.py"):
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - 解析失败的文件不属于本守卫范围
            continue
        _non_builtin = _KNOWN_NON_BUILTIN | _archive_instances(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not _is_builtin_open(node, _non_builtin):
                continue
            if "encoding" in {k.arg for k in node.keywords if k.arg}:
                continue
            if "b" in _mode_of(node):
                continue  # binary mode: encoding is irrelevant
            bad.append("%s:%d" % (p, node.lineno))
    return bad


# Ratchet baseline: pre-existing, accepted exceptions (never auto-fixed).
# Each entry must carry the reason it cannot be judged statically.
_BASELINE = set()
# 2026-10-05: the single entry that used to live here was a **misjudgement**,
# not a genuine exception -- see _is_builtin_open / _archive_instances.
# Keeping a line-number-keyed exemption in a repo that edits code was the
# real defect: inserting a line above it made the guard fail BOTH ways at once
# (stale-baseline + new-offender). Fixed at the source instead.


def _normalized(items):
    return {i.replace("/", "\\") for i in items}


class TestEncodingIsExplicit:
    def test_no_new_text_open_without_encoding(self):
        """Ratchet: no NEW text-mode ``open()`` without ``encoding=``.

        Baseline entries are pre-existing exceptions whose receiver cannot be
        judged statically (see ``_BASELINE``). Anything outside it fails.
        """
        offenders = _normalized(_find_offenders()) - _BASELINE
        assert not offenders, (
            "text-mode open() without encoding= (Windows uses locale encoding, "
            "so it breaks on other machines):\n" + "\n".join(sorted(offenders)))

    def test_baseline_entries_still_exist(self):
        """Guard against silently deleting a baseline entry (that would be fine
        functionally, but the comment explaining it must be cleaned up too)."""
        cur = _normalized(_find_offenders())
        stale = _BASELINE - cur
        assert not stale, (
            f"these baseline entries no longer trigger; remove them from "
            f"_BASELINE (and delete the stale reason comment): {sorted(stale)}")

    def test_helper_treats_binary_as_ok(self):
        tree = ast.parse('open(p, "wb")\n')
        node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
        assert "b" in _mode_of(node)

    def test_helper_sees_encoding_kwarg(self):
        tree = ast.parse('open(p, "r", encoding="utf-8")\n')
        node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
        assert "encoding" in {k.arg for k in node.keywords}

    def test_helper_excludes_non_builtin_open(self):
        tree = ast.parse("tarfile.open(p)\nos.open(p, 1)\nopen(p)\n")
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        builtin = [n for n in calls if _is_builtin_open(n)]
        assert len(builtin) == 1, "non-builtin open() not excluded"

    def test_guard_actually_catches_a_new_violation(self):
        """自检：守卫必须能咬人。构造一个违规调用，确认它被识别为 offender。

        没有这条，守卫可能因为启发式写错而"永远绿"（假绿）。
        """
        tree = ast.parse('open(p, "r")\n')
        node = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
        # 直接走判定逻辑：缺 encoding + 文本模式 => 违规
        assert "encoding" not in {k.arg for k in node.keywords}
        assert "b" not in _mode_of(node)
        # 而带 encoding 或二进制则不算
        tree_ok = ast.parse('open(p, "r", encoding="utf-8")\nopen(q, "rb")\n')
        for n in [x for x in ast.walk(tree_ok) if isinstance(x, ast.Call)]:
            assert "encoding" in {k.arg for k in n.keywords} or "b" in _mode_of(n)

    def test_current_repo_has_no_violation(self):
        """负面控制：本守卫在当前仓库上必须真的绿（否则是守卫本身写错了）。"""
        assert _normalized(_find_offenders()) - _BASELINE == set()
