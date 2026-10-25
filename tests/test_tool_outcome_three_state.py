"""P1-1 failure-semantics: tool outcome three-state guard (2026-10-25).

Root cause: success = (returncode == 0) globally, so "rc=0 but zero output"
is recorded the same as "really produced results" => downstream treats
"tool produced nothing" as "scanned and found no vuln".
This guard pins four things:
  1. rc != 0 => failed
  2. rc == 0 and empty output => empty (never ok)
  3. whitelisted resident/stdin tools tolerate empty => ok
  4. success field semantics unchanged (32 call sites unaffected)
"""
import inspect

from vulnclaw.core.tool_registry import (
    classify_tool_outcome,
    _TOOL_OUTCOME_OK,
    _TOOL_OUTCOME_EMPTY,
    _TOOL_OUTCOME_FAILED,
    _EMPTY_OUTPUT_OK_TOOLS,
)


def test_nonzero_rc_is_failed_even_with_output():
    assert classify_tool_outcome(1, "some output", "", "nmap") == _TOOL_OUTCOME_FAILED
    assert classify_tool_outcome(2, "", "err", "nmap") == _TOOL_OUTCOME_FAILED


def test_zero_rc_with_output_is_ok():
    assert classify_tool_outcome(0, "result", "", "nmap") == _TOOL_OUTCOME_OK
    assert classify_tool_outcome(0, "", "warning", "nmap") == _TOOL_OUTCOME_OK


def test_zero_rc_empty_output_is_empty_not_ok():
    assert classify_tool_outcome(0, "", "", "nuclei") == _TOOL_OUTCOME_EMPTY
    assert classify_tool_outcome(0, "   \n\t ", "  ", "ffuf") == _TOOL_OUTCOME_EMPTY


def test_whitelisted_stdin_tools_tolerate_empty():
    for name in ("interactsh-client", "mitmdump", "burp"):
        assert classify_tool_outcome(0, "", "", name) == _TOOL_OUTCOME_OK, name


def test_whitelist_matches_declared_constant():
    assert _EMPTY_OUTPUT_OK_TOOLS == frozenset(
        {"interactsh-client", "mitmdump", "burp"}
    )


def test_outcome_values_are_distinct():
    assert len({_TOOL_OUTCOME_OK, _TOOL_OUTCOME_EMPTY, _TOOL_OUTCOME_FAILED}) == 3


def test_raw_command_still_returns_success_field():
    import vulnclaw.core.tool_registry as tr
    src = inspect.getsource(tr)
    assert chr(34) + "success" + chr(34) + ": proc.returncode == 0," in src
    assert chr(34) + "outcome" + chr(34) + ": _outcome," in src
