# 2026-10-21 verify 阶段不产出 ai_verdict（pending_review 恒 100%）—— 根因与修复

## 现象
终稿 `pending_review.low_confidence` 恒为 100%：即使 LLM 已确认的 finding 也被降为 Info 并塞进
pending_review 桶，reason 一律 `low_confidence`。

## lead 定位的三处断点复核结论
三处坐标均**不是**功能性根因（坐标相对当前工作树已漂移）：

| lead 断点 | 实际情况 |
|---|---|
| (1) `orchestrator.py` 未继承 `StreamVerifyMixin`，`orchestrator_stream.py:169-170/:198` 是死代码 | 属实，但 stream verify 已**内联**在 `orchestrator.py:1116-1435`；`orchestrator_stream.py` 的 `StreamVerifyMixin` 是只被测试引用的死重复（`tests/test_ai_degradation_gate.py:489,532`、`tests/test_core_imports.py:162`、`tests/test_verify_loop_fixes.py:30`）。属于死代码卫生问题，不影响 pending_review。 |
| (2) `phases_verify.py:1564` 直接 return | 实际是自适应候选族执行器里的 `not_executed_by` 计数器自增，不是 return。真正的验证入口是 `_verify_all_findings`（:1759）。 |
| (3) `phases_executor.py:2551` 全局 finding 不入验证队列 | 全局扫描入队**早已实现**在 `phases_executor.py:2589-2601`（`_g_starve` 守卫），:2551 只是 check 兜底失败时的 debug 日志。 |

## 真正的系统性断点
`phases_verify.py` 的**确认路径从不写 `finding["ai_verdict"]`**。

1. scan 阶段 Bundle 预检把引擎模板写进 finding：`phases_executor.py:1546`
   （`"真实漏洞"` / `"非漏洞"`）与 `:1551`（`"Bundle解析失败，采用规则结果"`），
   且该 dict 与 `_pending_verify` 共享（:1553 注释）。
2. verify 阶段 LLM/技术验证命中后只改 `ai_result` / severity / confidence / votes，
   调用 `_add_finding` 后返回 —— **从不落 `vuln["ai_verdict"]`**。
   `phases_verify.py` 里写 `ai_verdict` 的位置只有降级/跳过分支
   （:2137 skip_low、:2155 skip_budget、:2194 差分级降级、:2272 技术信号保留、
   :2301 LLM 降级保留、:2323/:2342 prescreen）与 2026-10-19 本地规则兜底（:2037）。
3. 下游消费者**只读 `finding["ai_verdict"]`**：
   - 终稿门 `_apply_final_review_gate`（`phases_verify.py:2919-3004`）的 `_doubt_markers`
     含 `"非漏洞"`/`"待人工复核"` ⇒ 存疑；
   - `orchestrator._classify_finding_verdict`（`orchestrator.py:1396-1435`）同样只读该字段。

⇒ LLM 已确认的 finding 仍带着 scan 阶段的 `"非漏洞"` 进终稿门 ⇒ doubted=true、
无实锤 ⇒ severity 降 Info + `verdict="pending_review"`，reason 落 `low_confidence`
（仅当类型文本含"疑似"时才落 `suspicious_type`）⇒ **恒 100%**。

## 修复（单点）
`src/vulnclaw/ai/v100/phases/phases_verify.py` verify_one 尾部（原 :2064；补丁刚落下时
为 :2064-2092，因共享工作区他人并发编辑同一文件，最终坐标为 **:2136-2165**，文件 3129 行 /
179968 字节 / CRLF / revision `e1e7d47c2081c138c81a300fa0466bb8d9ee9dc01f61f4050a3cbb0357dffdb8`）：

- 当 `ai_result["confirmed"]` 或 `burp_verified` 为真、且当前 `ai_verdict` 不含
  `"真实漏洞"` 时，写 `真实漏洞（AI 交叉验证确认：<verification_method>`
  或 `真实漏洞（Burp 重放确认：<verification_method>`。
- 不确认时**不写**（降级/跳过/预算分支各有自己的 verdict，语义不变）。
- 已有更强结论（本地规则命中 :2109 / prescreen :2438 已写"真实漏洞"）时**不覆盖**。

**结构事实**：`verify_one` 是 `_verify_all_findings` 内的闭包（`phases_verify.py:1970`），
其函数体内**只有一个** `return ai_result, burp_verified`（现 :2165）—— 补丁放在这个唯一出口
之前，因此真 LLM / 技术验证 / OOB / Burp / 批量 preset **全部** confirm 路径都被覆盖，
不存在第二个分支绕过写回。

该点位于 `verify_one`，因此**同时覆盖**两条消费路径：流式增量批
（`orchestrator._stream_verify_batch` 临时替换 `_pending_verify` 后复用同一个
`_verify_all_findings`）与收尾 `_verify_all_findings`。

## 红 → 绿证据
`tests/test_verify_confirm_writeback.py`（11 tests）：

- pristine 源（revision `e62f66a6…`，3014 行）：4 FAILED
  - `test_llm_confirmed_finding_gets_ai_verdict_written_back`（`assert '真实漏洞' in '非漏洞'`）
  - `test_technically_confirmed_finding_gets_ai_verdict_written_back`
  - `test_incremental_batch_writeback_is_visible_to_final_gate`
  - `test_pending_review_composition_no_longer_all_low_confidence`
    （`['low_confidence','low_confidence'] == ['low_confidence']`，即 100% 对照）
- 打补丁后（revision `e1e7d47c…`）：11 passed（补丁刚落下时为 3043 行；行号漂移见上）
- 另跑 5 个相关文件（test_verify_confirm_writeback / test_verify_loop_fixes /
  test_b5_convergence_gate / test_ai_degradation_gate / test_core_imports）：**216 passed**

日志：`_runtime_cache/tmp/pytest_confirm_RED.txt`、`_runtime_cache/tmp/pytest_confirm_after_fix.txt`、
全量：`_runtime_cache/tmp/pytest_verify_chain.txt`。

## 为什么 pending_review 不再是恒 100%
修复后终稿门对"已确认"finding 的 `av` 含 `真实漏洞` 且不含任何 `_doubt_marker`，
`verdict != "suspicious"`（或含 `真实漏洞` 使 :2969 升级子句不成立）⇒ `doubted=False` ⇒
`if not doubted: continue` ⇒ **不进门、不降级、保 High**。未确认的 finding 行为完全不变
（仍走降级/跳过分支并照旧进桶），因此桶内构成从"100% low_confidence"变为按证据分流。

## 既有守卫的契约更新（tests/test_verify_double_count.py）

全量跑暴露出**唯一一条归本改动的失败**：
`tests/test_verify_double_count.py::test_genuine_path_behaviour_unchanged`（2026-10-17 T5
 双计数回归）断言 `assert "ai_verdict" not in f`，其模块 docstring 写
「非降级（实锤）路径**逐字不变**」。

这条断言锁死的正是本次要修的 defect 本身：确认路径不写 `ai_verdict`。若为了让它变绿而放宽
补丁，就等于承认「确认结论只活在 ai_result 里」是正确的 —— 那 pending_review 恒 100% 会原地
复发。因此**更新测试契约**而不是回退补丁：

- `:221` 原 `assert "ai_verdict" not in f` → 新契约：
  `av = f.get("ai_verdict", "")` / `assert av.startswith("真实漏洞")` /
  `assert "待人工复核" not in av` / `assert "非漏洞" not in av`。
- 用例 4 docstring 与模块 docstring 第 4 条同步改写为「其余字段逐字不变，唯一允许的差异是
  ai_verdict 必须写回确认结论」。
- T5 本体（降级分支只落库一次、不计 confirmed、不打确认日志、不出现 "2/1"）**一字未动**；
  差分降级分支 `phases_verify.py:2309` 无条件覆盖我的写回文本、`:2339` continue，
  故 `test_demoted_finding_*` 三条完全不受影响。
- 文件行尾按其原风格保持 LF（本仓库 `tests/` 新文件多为 LF，`src/` 多为 CRLF）。

## 全量测试结果与归因

日志：`_runtime_cache/tmp/pytest_verify_chain.txt`
（`pytest tests/ -q --tb=short -rfE --continue-on-collection-errors -p no:cacheprovider -n 4 --dist loadfile`）。
偏离 lead 原始命令的两处都是被预置破损逼出来的：`--continue-on-collection-errors`（否则
`tests/test_sensitive_file_severity.py:8` 的 `ImportError: cannot import name '_SEV_ORDER'`
会让整个采集中断），`-n 4 --dist loadfile`（串行跑在 41% 处长卡 + 跨文件顺序污染）。

结果：**10 failed + 1 collection error**。归因：

| # | 用例 | 归属 |
|---|---|---|
| 1 | test_baseline_comparison.py::test_specs_for_new_types_cover_cmdi_ssti_lfi | 预置（engine 载荷规格） |
| 2 | test_subprocess_cleanup.py::test_every_spawn_site_handles_cancellation | 预置 |
| 3 | test_layout_guard.py::test_root_is_clean（`.dsh-ops`） | 预置（环境目录） |
| 4 | test_layout_guard.py::test_pytest_session_leaves_no_new_untracked_files | 预置（继发于其它失败） |
| 5 | test_candidate_family_wiring.py::test_idor_param_without_identity_evidence_is_not_a_candidate | 预置（IDOR 工作流） |
| 6 | test_archive_budget.py::test_persistence_collection_excludes_archives | 预置 |
| 7 | test_memory_hygiene.py::test_canonical_memory_size_is_bounded（99KB > 96KB） | 预置（多代理追加 memory） |
| 8 | test_verify_double_count.py::test_genuine_path_behaviour_unchanged | **本改动，已按上文更新契约** |
| 9 | test_recon_liveness_gate.py::test_dead_target_skips_nuclei（22.39s） | 预置 / 机器负载抖动 |
| 10 | test_generated_reports_guard.py::test_reproducible_reports_match_their_generator | 预置（他人改生成器） |
| E | tests/test_sensitive_file_severity.py 采集 ImportError(`_SEV_ORDER`) | 预置（10-19 未提交 engine 改写） |

引擎类破损不在本次范围（`src/vulnclaw/engines/logic_leak_engines_2.py` 未提交改动 235+/58-，
mtime 2026-10-19，`_SEV_ORDER` 只存在于 `dependency_manifest_engine.py:155`）。
## 补记：RED/GREEN 复验（回环主机坑 + 最终计数）

第一轮 11 passed 之后，重跑时发现一个**测试自身**的坑：`tests/test_verify_confirm_writeback.py`
此前用 `http://127.0.0.1:9/item?id=1` 作 fixture URL，而**回环地址会命中 `danger_guard` 的
`[lab-exempt]` 放行规则**，于是确认分支的 `SafeExploit.auto_exploit`（phases_verify.py:2296 ->
core/exploit_verify.py:968）真的去发网络请求，在 127.0.0.1:9 上挂死 >90s。兄弟用例
（tests/test_verify_double_count.py、tests/test_verify_loop_fixes.py）用非回环
`http://fixture.local/...` 恰好被门卫拒绝，所以从未暴露。已做两处加固：

- `tests/test_verify_confirm_writeback.py:118-120`：URL 换成非回环 `http://fixture.local/item?id=1`；
- `tests/test_verify_confirm_writeback.py:132-139`：`_wire` 内只替换 phases_verify 模块引用
  （`monkeypatch.setattr(pv, "SafeExploit", _NoExploit, raising=False)`），零网络且不污染全局类。

复验结果（修复后源码，revision `ed0e34e7f45fb5c5eb7984b702cf484a56814121796309662af473aba699803f`）：

| 轮次 | 命令 | 结果 |
|---|---|---|
| RED（按补丁，字节级还原 pristine） | `pytest tests/test_verify_confirm_writeback.py -q --tb=line -rfE` | **6 failed / 5 passed** |
| GREEN（补丁源码） | 同上 | **11 passed / 0 failed** |
| GREEN 合跑 | `pytest tests/test_verify_confirm_writeback.py tests/test_verify_double_count.py tests/test_verify_loop_fixes.py -q --tb=line -rfE` | **31 passed / 0 failed** |

日志：`_runtime_cache/tmp/pytest_confirm_RED2.txt`、`pytest_confirm_final.txt`、`pytest_confirm_final2.txt`。

RED2 的 6 条失败正是缺陷链的逐环快照（`ai_verdict` 停在 scan 阶段的 Bundle 模板上）：

1. `AssertionError: verify 确认了漏洞却没写回 ai_verdict：'非漏洞'`
2. `AssertionError: LLM 已确认的 finding 仍被终稿门降级：['low_confidence'] （ai_verdict='非漏洞'）`
3. `AssertionError: 技术验证确认了却没写回 ai_verdict：'Bundle解析失败，采用规则结果'`
4. 同上、走技术确认通道
5. 增量批（`_stream_verify_batch` -> 同一 `_verify_all_findings`）路径同样看不到写回
6. `['low_confidence', 'low_confidence'] == ['low_confidence']` —— **恒 100% 的直接复现**：
   两条 finding 里只有一条真该进桶，另一条已被确认却仍被记成 low_confidence。

GREEN 后同一条日志变成：`⚠️ [终稿收敛] 1 条 AI/技术均未实锤的存疑发现已降级 Info`（2 -> 1），
即桶里那条确认过的 finding 已被移出 pending_review。

## 本轮改动的最终文件清单

| 文件 | 行号 | 性质 |
|---|---|---|
| src/vulnclaw/ai/v100/phases/phases_verify.py | 2136-2165（新增：9 行注释 :2137-2145 + 20 行守卫 :2146-2164） | 生产修复 |
| tests/test_verify_confirm_writeback.py | 118-120（URL）、132-139（SafeExploit 替身） | 测试加固 |
| tests/test_verify_double_count.py | 212-224、模块 docstring 第 4 条 | 既有守卫契约更新 |
| docs/records/2026-10-21-verify-writeback-fix.md | 全篇 | 过程记录 |
| .codebuddy/memory/2026-10-21.md | 追加段落 | 当日日志 |

未触碰：settings.py、scan_profiles.py、recon.py、orchestrator_stream.py、任何 engines/ 文件。
未执行 git commit。

