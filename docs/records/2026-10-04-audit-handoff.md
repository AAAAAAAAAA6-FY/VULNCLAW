# 2026-10-03~04 Deep Audit Handoff

Audience: whoever picks this up next (person or session).
This is the condensed version of `.codebuddy/memory/2026-10-03.md` and
`2026-10-04.md` -- those are the running logs; this file is conclusions plus
reusable methodology.

Scope: 8 audit dimensions, 23 real defects fixed.
Working tree at the end: `188 files changed`.

## 0. One-paragraph summary

The defects in this project cluster around **silence**. Not crashes, not
tracebacks -- rather "it looked like it finished, but a large part silently
vanished": exceptions swallowed into empty results, settings that never get
read, report fields nobody writes (so the UI shows a confident 0), a shared
session closed by a concurrent call that zeroes out an entire scan.

**Finding these requires runtime evidence and mechanical set-differencing.
Reading the code does not surface them.**


## 1. Defect list (by severity)

### P0 -- externally reachable / destructive / whole-scan loss

| # | Defect | Location | Impact |
|---|---|---|---|
| 1 | Global shared session closed by a concurrent caller | core/utils.py _SHARED_SESSION | Any concurrent tools/call zeroes out an ENTIRE scan (engines swallow Session-is-closed) |
| 2 | Path escape -> rmtree deletes outside workspace | code/repo_manager.py | MCP code.audit(repo=..%2F..) deletes the whole _runtime_cache |
| 3 | Metrics server binds 0.0.0.0 by default | core_modules/metrics.py | readable /metrics on every scan, no auth in the library |
| 4 | Browser-cookie temp DB leaks on the error path | core/auth/browser_cookie.py | On Windows the sqlite handle survives => plaintext cookies persist in TEMP |
| 5 | Dashboard path traversal (arbitrary file read) | dashboard/server.py | reachable with the DEFAULT config |
| 6 | ReDoS in the e-mail regex | engines/input_content_engines.py | measured 448.7s for a 200KB input (0.252s after the fix) |


### P1 -- wrong conclusions shown to the user / silent capability loss

| # | Defect | Location | Impact |
|---|---|---|---|
| 7 | review_manifest never written | report_generator.py, phases_report.py | report ALWAYS says no-review-clues-needed (false reassurance) |
| 8 | two severity conventions | report_generator.py | data mixes case + Chinese => HTML shows Critical as 0 while it is 1 |
| 9 | asset cards read the wrong key | report_generator.py | alive-assets always 0 (data is in alive_assets) |
| 10 | scan.stop overwritten by worker | mcp_server.py | stop lost => keeps sending traffic and burning LLM budget |
| 11 | RUNNING jobs evicted from the job table | mcp_server.py | state stuck, cannot cancel, findings lost |
| 12 | ai_mode=None treated as OFF | ai/dispatcher.py | multi-agent LLM orchestration silently never runs |
| 13 | subprocess not killed on timeout (4 sites) | semgrep/codeql/sqlmap adapters | orphan processes + temp leaks + PermissionError masking TimeoutError |
| 14 | SQLMapWrapper cleanup only in one branch | deepsec/sqlmap_wrapper.py | one leaked TEMP dir per SQLi parameter |
| 15 | five dead settings | config/settings.py etc | max_paths / report_sarif / report_include_poc / crawl_js_sourcemap / extra_headers never read |
| 16 | permanent ban raises OverflowError | core/mcp_server.py | banned IP gets 500 instead of 429 |
| 17 | non-reentrant asyncio.Lock | verify_ai.py | not wired yet, but wiring it deadlocks 100% |


## 2. What was DISPROVEN (do not fix these again)

| Alleged problem | Measured reality |
|---|---|
| ReDoS in the private-key redaction regex | Acting on it would INTRODUCE a bug: capping the body stops masking real 50KB PEM blocks, so plaintext keys would land in logs. Reverted; a test now pins the masking. |
| Quadratic backtracking in code/graph.py import parsing | 8000 spaces on one line still runs in under 1ms (Python 3.11+ optimizes it) |
| llm_as_judge_dedup / hallucination_suppression always trimming | already wired long ago in phases_verify.py; the note was stale |
| tool_directory.yaml danger field not wired | on purpose; danger_guard.py:65 documents that the gate must not read it |
| asset_surface_repos / max_burp_history dead | already wired |
| Windows encoding hygiene | healthy: 5 candidates, 4 false positives, 1 fixed |
| 12 reported concurrency races | false positives: check-then-act with no await in between |


## 3. Reusable methodology (the real value of these two days)

### 3.1 Six ways to locate a defect that reading code will not reveal

1. **Mechanical set difference.** Extract every field the report templates READ,
   subtract the fields that have a WRITER anywhere in the repo. The remainder is
   the defect list. One script covered 15 fields and proved 13 were healthy
   (avoiding re-auditing them) while finding the 2 dead ones.
2. **grep the literal value space** of a field, not just its name. That is how we
   found severity shipping as lower-case, Title-case, UPPER and Chinese at once.
3. **Grow a probe with the smallest real data.** For modules that never ran, a
   probe is the only way to get past the second defect.
4. **Diff against the git index** to obtain the pre-fix version and drive both
   side by side on the same input.
5. **Run the test file twice in one session.** Green then red means state leaks
   between tests; that single check found a suite whose assertions depended on
   execution order.
6. **Ask what the code would show if the data were empty** (dead code paths,
   never-written fields). That is how the always-0 cards were found.


### 3.2 Judging concurrency: the only question that matters

**Is there an await between the check and the act?** Not whether a lock exists.
A synchronous function doing check-then-act is atomic under asyncio.
Corollary: a lock that only guards CREATION does not stop another task from
CLOSING the thing you are using -- that is exactly how the shared session bug
happened, and the fix was a reference-counted lease, not a bigger lock.

### 3.3 Two failure modes that look identical

- the value is None (there is genuinely nothing), and
- the value is unknown (we never collected it)

They render the same, so an empty result reads as a negative answer. Every fix
that only added logging missed this. Where it mattered we introduced a third
state (unknown / inconclusive / not-covered).

### 3.4 Wiring a dead config: three questions, all required

1. Does the consumer clamp with min/max/len? It can eat the whole difference --
   a 150 literal was already saturated by a 99-item pool, so 150 vs 600 changed
   nothing: the config was dead but the behaviour was already correct.
2. Is the declared default identical to the current hard-coded behaviour?
3. Is there a test asserting the current behaviour? Assertions on True-style
   flags are safe; assertions on a hard-coded number must be updated.

### 3.5 Calibrate mechanical scanners before trusting them

My first open() scanner reported 18 offenders; the truth was 5, then 1.
Two bugs: the mode lives in args[1] not args[0], and os.open / tarfile.open /
zipfile.open are not the builtin open. A wrong scanner does not merely waste
time -- it makes you "fix" working code. Calibrate on a hand-verified sample
first, and keep a ratchet baseline carrying a written reason per entry.

### 3.6 "Fixed once" does not mean "works"

review_exporter was repaired on 2026-09-17 (an async bug) and stayed at zero
callers, because a second defect (KeyError on a missing field) blocked every
wiring attempt. For a module that has never run, the acceptance bar is that
minimal real data runs end to end -- not that the known bug is gone.


## 4. Verification assets

### 4.1 Live proofs (re-runnable)

    python scripts/live_proofs.py          # all three
    python scripts/live_proofs.py --only 2 # one of them

These drive the REAL code with the MINIMAL real input and compare against the
pre-fix version taken from the git index. They deliberately do NOT mock the
logic under test -- only network calls. Two of the three defects could not even
be executed before the fix (one deleted the fixture tree, one raised KeyError),
so "write a failing test first" was not an option for them.

    [PASS] RepoManager path escape -> rmtree destroys parent tree
    [PASS] global _SHARED_SESSION mutual close -> scan silently zeroed
    [PASS] review_manifest dead field -> report always claimed no clues

### 4.2 Regression guards added (tests/)

| File | Guards |
|---|---|
| test_subprocess_cleanup.py | kill+wait on timeout, temp dir lifecycle, cleanup must not mask real errors |
| test_filename_safety.py | shared safe-filename-fragment validator, dashboard traversal, cookie temp cleanup |
| test_repo_manager_security.py | repo name fragment safety, dest stays inside workspace |
| test_report_severity_consistency.py | severity normalisation, cards sum == total |
| test_report_asset_cards.py | asset cards read the real key, no dead-key reads |
| test_review_manifest_wiring.py | manifest wiring, fail-safe, files land in a dedicated subdir |
| test_encoding_guard.py | ratchet: no NEW text-mode open() without encoding= |

### 4.3 Audit reports (kept for reference)

    _runtime_cache/race_report.md    concurrency findings incl. the 12 false positives
    _runtime_cache/redos_report.md   ReDoS findings incl. the disproved ones
    _runtime_cache/win_leak_report.md  Windows + resource-leak findings

## 5. Open items for the next owner

### Needs a product decision (NOT a bug, do not "fix" unilaterally)

1. `code_audit_runner.py` still returns 0 unconditionally, so the CLI exits 0
   even when the audit failed. Changing it WILL break
   `test_scan_main.py::test_semgrep_missing_degrade`, which treats
   "semgrep missing + errors non-empty => return 0" as a normal degraded path.
   Someone must define the fatal-vs-degradable boundary first.
2. The "high value assets" report card has NO data source anywhere in the repo
   and no agreed definition (`narrate.py` uses `high_value` to mean
   high-value *findings*, a different thing). Either define it or drop the card.
   It was deliberately left at 0 rather than fabricating a number.

### Known environment-red tests (not regressions)

- `test_core_imports.py::TestSessionManagerExitCleanup` (2 cases): the IDE sandbox
  bulk-delete guard intermittently raises WinError 50/6 in this environment.
- `test_oob_selfhost.py::TestLocalHTTPListener` (3 cases): needs a real local
  HTTP listener; passes when run alone, flaky inside the full suite.

### Low severity, still open

- helm templates have never been rendered (no helm binary on this machine).
- MCP HTTP transport had zero coverage; 15 tests were added this round.
- `run_tool` still does not consult COMPLIANCE_MODE at the tool level for every
  call site (only CLITool and burp_intruder go through require_tool_approval).

### 6. 云元数据端点（SSRF）清单扩容 —— 待排期（本轮只做消重，未扩容）

本轮已完成"消重 + 守卫"（权威清单 = `core/utils.py::CLOUD_METADATA_ENDPOINTS`，
消费方 4 处：`net_ssrf_engines.py:83` payload、`framework_zero_day_engines_2.py:300`
探测目标、`input_business_engines.py:67` 厂商派生、`net_engines.py:27` re-export 壳；
新增沙箱出口防护 `core/sandbox.py::_metadata_deny_hosts()` 从清单派生）。
守卫：`tests/test_ssrf_metadata_endpoints.py`（含"src/ 下所有含元数据字面量的文件
必须登记分类"这条结构守卫）。

下列地址**已查明不在权威清单内**，属主动探测请求集变更，需单独一轮"扩容 + 全量对齐"，
不要零散塞进其它改动里（diff 难审、也无法判断哪个才是权威口径）：

| 地址 | 厂商/用途 | 当前所在位置 | 被谁消费 | 若收进清单的影响 |
|---|---|---|---|---|
| `192.0.0.192` | Oracle Cloud IMDS | `core/sandbox.py:63` `_EXTRA_METADATA_HOSTS` | 仅沙箱出口拦截 | SSRF 引擎 +1 payload、云容器引擎 +1 探测目标 |
| `fd00:ec2::254` | AWS IMDS **IPv6** | 同上 | 仅沙箱出口拦截 | 同上（URL 需方括号 `[fd00:ec2::254]`） |
| `168.63.129.16` | Azure WireServer（平台证书/代理） | **全仓无** | 无 | SSRF 引擎 +1 payload（高价值 Azure 专项） |
| `169.254.170.2` | ECS task metadata | **全仓无** | 无 | 同上 |
| `http://169.254.169.254/latest/api/token` | AWS **IMDSv2** 令牌端点 | `engines/framework_zero_day_engines_2.py:369,372` | 云容器暴露引擎 IMDSv2 阻断验证 | 需自定义 `X-aws-ec2-metadata-token-ttl-seconds` 头，**不是纯 GET payload**，直接进清单会让 SSRF 引擎发出无意义的裸 GET |
| `http://169.254.169.254/latest/meta-data/instance-id` | 云实例 ID | `deepsec/exploit_chain.py:482` | 危险模式 SSRF 主动利用目标 | exploit_chain 需按厂商语义挑选，不宜全量灌入 |
| `http://127.0.0.1:22` / `:6379` 等内网服务 | exploit_chain 内网探测 | `deepsec/exploit_chain.py:483-485` | 同上 | 非元数据端点，属另一类清单（内网服务），本轮不动 |

配套注意：`deploy/` 下的 yaml 与 `scripts/` 未纳入本轮守卫的扫描范围
（守卫只扫 `src/vulnclaw/**` 的 `.py/.yaml`）。
