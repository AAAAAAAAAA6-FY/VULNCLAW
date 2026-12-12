# -*- coding: utf-8 -*-
"""负向对照注册表：证明「守卫真的能被打红」。

## 为什么需要这个文件

本仓所有守卫的验收标准都是同一句：**能被反例打死的才算守卫，打不死的那就是装饰**。
但在 2026-11-03 之前，这些"实弹负向对照"全部以一次性脚本形式躺在
`_runtime_cache/tmp/negctl_*.py`（gitignore，不随仓库分发）里，导致两个问题：

1. **别人 clone 下来没有**。守卫是否被验证过，只存在于我的会话记录里，仓库里查不到。
2. **锚点会静默腐烂**。2026-11-03 复核时重跑 11 个脚本，2 个报 `ANCHOR_NOT_FOUND`
   就 `continue` 跳过了 —— 其中 `scripts/predicate_mutation.py` **全文 CRLF**，
   而脚本用 `\n` 拼 needle，永远匹配不上。**它看起来"跑过了"，实际什么都没验证。**

第 2 条是最糟的假绿：一个失效的负向对照，比没有负向对照更危险，因为它给出
"已验证"的错觉。所以本文件把两件事拆开：

- **锚点校验（默认跑，秒级）**：`test_every_case_anchor_exists` 等四条用例，
  只做静态检查 —— 每条 case 的目标文件在不在、锚点文本在不在、锚点是否唯一、
  引用的守卫测试名还在不在。**换行风格在比对时归一化**，所以 CRLF/LF 不会造成假阴性。
  这一层专门拦"锚点腐烂"这个失效模式。
- **实弹执行（`RUN_NEGATIVE_CONTROLS=1` 才跑，十几分钟）**：真改文件 → 跑守卫
  → 断言变红 → 字节级恢复 → 核对 sha256。每个 case 独立 parametrize。

为什么实弹执行不默认跑：16 个 case 每个都要起一次 pytest 子进程（每个 20–450s），
塞进全量会把 4 分钟的套件变成 20 分钟。但**默认不跑不等于不验证** —— 锚点层
天天跑，实弹层用一条命令可复现。

## 怎么用

```powershell
# 只验锚点（默认，随全量跑）
python -m pytest tests/test_negative_controls.py -q

# 真跑全部实弹负向对照
$env:RUN_NEGATIVE_CONTROLS="1"; python -m pytest tests/test_negative_controls.py -q

# 只跑某一条
$env:RUN_NEGATIVE_CONTROLS="1"; python -m pytest "tests/test_negative_controls.py" -q -k ib_edge
```

## 加新 case 的规矩

新增守卫时必须同时在这里登记一条 case，否则新守卫就是"没被打死过的守卫"。
登记后**先跑一遍锚点校验**；锚点不对会立刻红，不会像 tmp 脚本那样静默跳过。

## 这个文件**不能并发跑**（2026-11-04 血账）

实弹层的动作是「改源码 → 跑守卫 → 写回原字节」。两个进程同时做这件事，会互相
看到对方的变异窗口，产生两类恶果：

1. **假红**：读到别人正在变异的文件，锚点 0 次、守卫意外 GREEN，结论全不可信。
2. **真损坏**：A 抓的"原字节"是在 B 变异之后读的 ⇒ A 把**变异版**当成原文写回去，
   变异就永久留下了。2026-11-04 本仓实际发生过两次：
   `scripts/predicate_mutation.py:552`（`if False:  # NEGATIVE CONTROL`）与
   `:628`（`if True:  # NEGATIVE CONTROL`）。当时残留行号一直在漂
   （`:552` → `:628` → `:597`），这就是活变异窗口的指纹。

所以 `run_case` 现在**先拿一把跨进程互斥锁**（`_runtime_cache/.negative_controls.lock`），
拿不到就当场抛错并说清是谁在跑，而不是"试试看"。锁只在单条 case 的变异窗口内持有，
case 之间会释放，因此同进程串行跑 46 条不受影响；但 `--dist load` 这类会把同一个文件
拆到多个 worker 的调度方式会被这把锁拦住 —— 那是**故意的**，`--dist loadfile`
（本仓全量测试用的就是它）才安全。
"""

from __future__ import annotations

import ast
import hashlib
import io
import os
import pathlib
import subprocess
import sys
import time
import tokenize

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENV_FLAG = "RUN_NEGATIVE_CONTROLS"

#: 注册表少于这个数就说明有人在删 case（而不是"没有缺陷了"）
MIN_CASES = 48


# ============================================================
# 注册表：每条 case = 「把哪一段拆掉 → 哪个守卫必须红」
# ============================================================
# 字段：
#   id      稳定标识（-k 用）
#   target  要改的仓库相对路径
#   needle  要被替换掉的原文（换行风格在比对时归一化为 \n）
#   broken  替换成什么（故意破坏）
#   guard   必须变红的 pytest 节点（文件::测试名，或文件整份）
#   why     一句话说明「这条守卫守的是什么」
CASES: tuple[dict, str] = (  # type: ignore[assignment]
    # ---------------- T4 判据变异器（scripts/predicate_mutation.py，全 CRLF） -------------
    {
        "id": "pm_equivalence_literal_bindings",
        "target": "scripts/predicate_mutation.py",
        "needle": "    bindings = _literal_bindings(tree)",
        "broken": "    bindings = {}  # NEGATIVE CONTROL",
        "guard": "tests/test_predicate_mutation.py::test_escape_on_loop_bound_literal_is_marked_equivalent",
        "why": "等价判定退化成 Constant-only ⇒ 循环/推导式绑定的等价变异会被算成假 SURVIVED",
    },
    {
        "id": "pm_equivalence_comprehension",
        "target": "scripts/predicate_mutation.py",
        "needle": (
            "            elif isinstance(n, ast.comprehension):\n"
            "                pairs.append((n.target, n.iter))"
        ),
        "broken": (
            "            elif isinstance(n, ast.comprehension):\n"
            "                pass  # NEGATIVE CONTROL"
        ),
        "guard": "tests/test_predicate_mutation.py::test_escape_inside_generator_expression_is_marked_equivalent",
        "why": "只认 ast.For 不认 ast.comprehension ⇒ 生成器表达式的绑定漏判（2026-11-03 真实事故）",
    },
    {
        "id": "pm_clause3_kill_attribution",
        "target": "scripts/predicate_mutation.py",
        "needle": (
            '            if sites and any(s["in_tests"] for s in sites):\n'
            '                status = "KILLED"'
        ),
        "broken": '            if True:  # NEGATIVE CONTROL\n                status = "KILLED"',
        "guard": "tests/test_predicate_mutation.py",
        "why": "条款③：失败点落在 src/ 也只是把被测代码炸了，不能算判据被守住",
    },
    {
        "id": "pm_clause3_baseline_gate",
        "target": "scripts/predicate_mutation.py",
        "needle": "    if baseline is not None and not baseline[0]:",
        "broken": "    if False:  # NEGATIVE CONTROL",
        "guard": "tests/test_predicate_mutation.py",
        "why": "基线红时整批必须记 BASELINE_RED —— 一条本来就红的测试证明不了任何判据",
    },
    {
        "id": "pm_clause3_failure_site_parse",
        "target": "scripts/predicate_mutation.py",
        "needle": "        sights.append({",
        "broken": "        continue  # NEGATIVE CONTROL\n        sights.append({",
        "guard": "tests/test_predicate_mutation.py",
        "why": "解析不出失败点必须记 KILLED_UNATTRIBUTED（保守不认），不能默认 KILLED",
    },
    {
        "id": "pm_site_packages_filter",
        "target": "scripts/predicate_mutation.py",
        "needle": 'if "/site-packages/" in rel or rel.startswith("venv/") or rel.startswith(".venv/"):',
        "broken": "if False:  # NEGATIVE CONTROL",
        "guard": "tests/test_predicate_mutation.py::test_parse_failure_sites_drops_third_party_site_packages",
        "why": "第三方站点包的 warning 混进失败点表 ⇒ 报告自相矛盾（2026-11-03 事故）",
    },
    {
        "id": "pm_no_report_switch",
        "target": "scripts/predicate_mutation.py",
        "needle": "    if not args.no_report:",
        "broken": "    if True:  # NEGATIVE CONTROL",
        "guard": "tests/test_predicate_mutation.py::test_no_report_keeps_the_official_report_untouched",
        "why": "批跑会把 13 节正式报告覆盖成 4 节（2026-11-03 事故，35082B→5938B）",
    },
    # ---------------- T7 变形测试的三层闸门 ----------------
    {
        "id": "t7_ib_edge_gate",
        "target": "src/vulnclaw/engines/input_business_engines.py",
        "needle": '_ib_edge = _ib_origin.source in ("edge", "generic_error")',
        "broken": "_ib_edge = False  # NEGATIVE CONTROL",
        "guard": "tests/test_metamorphic_findings.py::test_ib_status_manipulation_origin_gate",
        "why": "边缘页回显会被误判成业务逻辑漏洞（High），必须降成 Info 并标待人工确认",
    },
    {
        "id": "t7_wa_edge_gate",
        "target": "src/vulnclaw/engines/web_advanced_engines.py",
        "needle": 'if _wa_origin.source in ("edge", "generic_error"):',
        "broken": "if False:  # NEGATIVE CONTROL",
        "guard": "tests/test_metamorphic_findings.py::test_wa_prototype_pollution_verify_gate",
        "why": "边缘页会伪造原型污染「验证成功」，闸门失效就返回假 URL",
    },
    {
        "id": "t7_dc_escape_gate",
        "target": "src/vulnclaw/engines/deep_chimera.py",
        "needle": "return body.count(marker_txt) <= body.count(_esc)",
        "broken": "return False  # NEGATIVE CONTROL",
        "guard": "tests/test_metamorphic_findings.py::test_dc_deep_chimera_origin_and_escape_gates",
        "why": "层3 转义判别：原文里只出现转义版说明是反射而非执行",
    },
    {
        "id": "t7_fw_edge_gate",
        "target": "src/vulnclaw/engines/framework_zero_day_engines.py",
        "needle": '_fw_origin.source in ("edge", "generic_error")',
        "broken": "False  # NEGATIVE CONTROL",
        "guard": "tests/test_metamorphic_findings.py::test_fw_log4shell_origin_gate",
        "why": "Log4Shell 在边缘页上是 Critical→Info，闸门失效会误报高危",
    },
    {
        "id": "t7_llm_edge_gate",
        "target": "src/vulnclaw/engines/llm_security_engines.py",
        "needle": '_llm_origin.source in ("edge", "generic_error")',
        "broken": "False  # NEGATIVE CONTROL",
        "guard": "tests/test_metamorphic_findings.py::test_llm_probe_endpoint_origin_gate",
        "why": "LLM 探测端点的 High 默认值必须被边缘页闸门降级",
    },
    # ---------------- 挂起 / 泄漏 / 接线 ----------------
    {
        "id": "gen_isolation_in_process_main",
        "target": "tests/test_generated_reports_guard.py",
        "needle": "proc = subprocess.Popen(",
        "broken": (
            '        _negctl_mod = __import__(spec["module"])  # NEGATIVE CONTROL\n'
            "        _negctl_mod.main()\n"
            "proc = subprocess.Popen("
        ),
        "guard": (
            "tests/test_generated_reports_guard.py::"
            "TestGeneratorIsolationHasTeeth::test_run_generator_does_not_call_main_in_process"
        ),
        "why": "生成器必须留在子进程：进程内调 main() 会把 pytest 永久挂死（v18 事故）",
    },
    {
        "id": "rank_shadow_callsite",
        "target": "src/vulnclaw/cli.py",
        "needle": "asyncio.run(rank_findings_shadow(",
        "broken": "asyncio.run(_negctl_disabled_shadow(",
        "guard": "tests/test_rank_wiring_guard.py::test_shadow_ranker_has_a_production_callsite",
        "why": "T9 排序器必须真有生产调用点 —— 本仓已三次出现「有实现有测试但跑不到」",
    },
    {
        "id": "target_lab_stop_on_failure",
        "target": "tests/test_target_lab.py",
        "needle": "        finally:\n            await lab.stop()",
        "broken": "        finally:\n            pass  # NEGATIVE CONTROL",
        "guard": "tests/test_target_lab.py::TestTargetLabLifecycle::test_start_stop_sqli",
        "why": "断言失败必须仍 stop 本地靶机，否则端口不释放、后续用例随机失败",
    },
    {
        "id": "hang_guard_client_session_timeout",
        "target": "tests/test_parsing_shadow.py",
        "needle": "async with ClientSession(timeout=ClientTimeout(total=30)) as s:",
        "broken": "async with ClientSession() as s:  # NEGATIVE CONTROL",
        "guard": "tests/test_hang_risk_guard.py::TestNoUnboundedWaits",
        "why": "无 timeout 的 ClientSession 吃 aiohttp 默认 300s，挂住时没有任何输出",
    },
    # ---------------- 限流器 acquire() 的等待上界（src/vulnclaw/ai/orchestration/rate_limiter.py，全 CRLF） ----
    # 这里守的不是「加 timeout」，而是「等待本来就有上界」这条结构性事实。
    # 给 14 处调用点包 asyncio.wait_for 反而会掩盖「限流器本来就该等」的语义。
    {
        "id": "rl_drop_min_cap",
        "target": "src/vulnclaw/ai/orchestration/rate_limiter.py",
        "needle": "        slept = min(wait, self._max_wait_time)",
        "broken": "        slept = wait  # NEGATIVE CONTROL",
        "guard": (
            "tests/test_rate_limiter_bound_guard.py::"
            "TestAcquireWaitIsBounded::test_sleep_uses_the_capped_value"
        ),
        "why": "封顶被拆掉 ⇒ acquire() 会睡满 wait（冷却 30s 就真睡 30s），14 处叠加可拖死引擎 deadline",
    },
    {
        "id": "rl_sleep_inside_lock",
        "target": "src/vulnclaw/ai/orchestration/rate_limiter.py",
        "needle": "            wait = max(0.0, slot - now)",
        "broken": (
            "            wait = max(0.0, slot - now)\n"
            "            await asyncio.sleep(min(wait, self._max_wait_time))  # NEGATIVE CONTROL"
        ),
        "guard": (
            "tests/test_rate_limiter_bound_guard.py::"
            "TestAcquireWaitIsBounded::test_sleep_is_outside_the_lock"
        ),
        "why": "sleep 挪回锁内 ⇒ 全局串行化（2026-10-22 事故：10 路每路 76.8~81.4s、累计 790.68s，finding=0）",
    },
    {
        "id": "rl_cap_becomes_zero",
        "target": "src/vulnclaw/ai/orchestration/rate_limiter.py",
        "needle": "        self._max_wait_time = settings.rate_limiter_max_wait",
        "broken": (
            "        self._max_wait_time = settings.rate_limiter_max_wait"
            " - settings.rate_limiter_max_wait  # NEGATIVE CONTROL"
        ),
        "guard": (
            "tests/test_rate_limiter_bound_guard.py::"
            "TestCapValueIsSane::test_ctor_picks_up_the_cap_from_settings"
        ),
        "why": "cap 变 0 不是「等得更短」而是「限速静默失效」（实测 4 次 acquire 全返回 0.0、耗时 0.0002s）",
    },
    # ---------------- 影子判据链路（L1 落盘 / L2 分歧 / L3 聚合） ----------------
    # 影子判据的价值全在「降级不能混进分歧」这一条：候选判据坏掉时若把
    # primary 当成自己的答案，分歧率会归零、报告显示「两套判据完全一致」，
    # 于是离线聚合层会把一个根本没在工作的候选判据评为"可写回"。
    {
        "id": "shadow_exception_becomes_primary",
        "target": "src/vulnclaw/core/shadow_predicate.py",
        "needle": (
            "    except Exception as exc:  # noqa: BLE001 - Observers must not affect the observed\n"
            "        shadow = None\n"
        ),
        "broken": (
            "    except Exception as exc:  # NEGATIVE CONTROL\n"
            "        shadow = bool(primary_value)\n"
        ),
        "guard": (
            "tests/test_shadow_predicate.py::"
            "TestNeverRaises::test_candidate_exception_becomes_degraded"
        ),
        "why": "候选判据抛异常时若回填 primary ⇒ 降级伪装成「一致」，分歧率归零、坏判据被评成可写回",
    },
    {
        "id": "shadow_degraded_counts_as_divergence",
        "target": "src/vulnclaw/core/shadow_predicate.py",
        "needle": "    divergence = shadow is not None and shadow != bool(primary_value)\n",
        "broken": "    divergence = shadow != bool(primary_value)  # NEGATIVE CONTROL\n",
        "guard": (
            "tests/test_shadow_predicate.py::"
            "TestDegradedIsNotDivergence::test_degraded_record_has_divergence_false"
        ),
        "why": "降级（shadow is None）一旦计入分歧 ⇒ 坏掉的候选判据因为「分歧很多」看起来最有价值",
    },
    {
        "id": "shadow_empty_ledger_looks_normal",
        "target": "scripts/shadow_attribution_report.py",
        "needle": '    if not overall or int(overall.get("seen", 0) or 0) == 0:\n',
        "broken": "    if not overall:  # NEGATIVE CONTROL\n",
        "guard": (
            "tests/test_shadow_attribution_report.py::"
            "TestEmptyLedgerIsNotAnEmptyResult::test_report_says_no_records_when_window_is_empty"
        ),
        "why": "summarize_records([]) 返回全零字典不是空字典 ⇒ 空账本会打出一张全零表，方向完全相反",
    },
    # ---------------- 归因账本并发追加（2026-11-04 四象限实测） ----------------
    {
        "id": "shadow_append_no_file_lock",
        "target": "src/vulnclaw/core/shadow_predicate.py",
        "needle": "                        _lock_fd(lock_fh.fileno())\n",
        "broken": "                        pass  # NEGATIVE CONTROL：去掉跨进程文件锁\n",
        "guard": (
            "tests/test_shadow_predicate.py::"
            "TestConcurrentAppendIsLossless::test_processes_do_not_lose_lines"
        ),
        "why": (
            "Windows 的 open(path,'a') 不是原子追加（CRT 先 lseek 再 write）⇒ "
            "去掉文件锁后 6 进程写 2400 行只落 1545 行、撕裂 3 行，离线聚合会得出「分歧率很低」的假结论"
        ),
    },
    {
        "id": "shadow_append_no_thread_lock",
        "target": "src/vulnclaw/core/shadow_predicate.py",
        "needle": "        with _APPEND_LOCK:\n",
        "broken": "        if True:  # NEGATIVE CONTROL：去掉进程内锁\n",
        "guard": (
            "tests/test_shadow_predicate.py::"
            "TestConcurrentAppendIsLossless::test_append_takes_both_locks"
        ),
        "why": (
            "线程锁只管成本不管正确性：四象限实测只拆它一行不丢（文件锁按句柄生效，顺带串起同进程线程），"
            "所以只能由结构断言守 —— 挂行为用例等于编一条不存在的现象"
        ),
    },
    {
        "id": "shadow_attribute_raises_on_garbage",
        "target": "src/vulnclaw/core/shadow_predicate.py",
        "needle": "    except Exception:  # noqa: BLE001 - Attribution failure must not affect the judgment\n        return None\n",
        "broken": "    except ZeroDivisionError:  # NEGATIVE CONTROL：只剩这一种异常被吞\n        return None\n",
        "guard": (
            "tests/test_shadow_predicate.py::"
            "TestAttributeNeverRaisesOnGarbage::test_garbage_returns_none_without_raising"
        ),
        "why": (
            "attribute() 的 docstring 承诺「绝不抛」，但 PredicateAttribution(...) 曾在 try 外面 ⇒ "
            "传非 ShadowResult 就 AttributeError 打崩生产判定（观察者反而成了风险源）"
        ),
    },
    # ---------------- 探针子进程隔离（tests/test_re_static_guard.py，v29 概率红） -----------
    {
        "id": "probe_staged_outside_shared_tmp",
        "target": "tests/test_re_static_guard.py",
        "needle": '    scratch = _SCRATCH_ROOT / f"run_{uuid.uuid4().hex[:12]}"\n',
        "broken": '    scratch = probe.parent  # NEGATIVE CONTROL：退回共享 tmp\n',
        "guard": (
            "tests/test_re_static_guard.py::"
            "TestProbeRunsOutsideSharedTmp::test_probe_is_staged_outside_the_shared_tmp_root"
        ),
        "why": (
            "探针留在 `_runtime_cache/tmp` 下 ⇒ 子 pytest 收集时 os.scandir 会把共享 tmp 的条目"
            "全变成 Dir 节点，xdist 下撞上别的 worker 正在删的 idor_mutant_* 就 "
            "FileNotFoundError ⇒ returncode=2 ⇒ 概率假红（v29 唯一红，audithook 实测 1 次 vs 0 次）"
        ),
    },
    {
        "id": "probe_child_budget_bounded",
        "target": "tests/test_re_static_guard.py",
        "needle": "            timeout=_PROBE_TIMEOUT_S,\n",
        "broken": "            timeout=None,  # NEGATIVE CONTROL：退回无上限\n",
        "guard": (
            "tests/test_re_static_guard.py::"
            "TestProbeRunsOutsideSharedTmp::test_probe_is_staged_outside_the_shared_tmp_root"
        ),
        "why": (
            "子 pytest 一旦挂住（它自己要跑 7 个生成器、其中 fixture_health_check 单跑就 44s），"
            "本用例会永久等下去；`timeout=None` 等于把整个全量的挂死权交给探针"
        ),
    },
    {
        "id": "probe_staging_copies_source_bytes",
        "target": "tests/test_re_static_guard.py",
        "needle": "        staged.write_bytes(probe.read_bytes())\n",
        "broken": '        staged.write_bytes(b"def test_probe():\\n    assert True\\n")  # NEGATIVE CONTROL\n',
        "guard": (
            "tests/test_re_static_guard.py::"
            "TestProbeRunsOutsideSharedTmp::test_probe_is_staged_outside_the_shared_tmp_root"
        ),
        "why": (
            "暂存的必须是**调用方给的**那段探针；暂存一份自造样本会让四条牙齿对照全部失去意义"
            "（正对照与坏结局跑的不再是同一段源码）"
        ),
    },
    # ---------------- header 大小写（2026-11-04 真实靶场 P0 事故） ----------------
    {
        "id": "read_response_returns_bare_dict",
        "target": "src/vulnclaw/core/utils.py",
        "needle": "                return resp.status, text, _CIHeaders(resp.headers)\n",
        "broken": "                return resp.status, text, dict(resp.headers)  # NEGATIVE CONTROL\n",
        "guard": (
            "tests/test_header_case_guard.py::"
            "test_read_response_returns_ci_headers_not_bare_dict"
        ),
        "why": (
            "`dict(resp.headers)` 把 aiohttp 的 CIMultiDict 降级成普通 dict ⇒ 服务端发小写 "
            "`location:` 时 headers.get('Location') 恒空 ⇒ OpenRedirectEngine 拿到真 302 却"
            "只能落 severity='Low'、evidence='响应状态码 302，但 Location 头为空'"
        ),
    },
    {
        "id": "dedup_replay_downgrades_headers",
        "target": "src/vulnclaw/core/utils.py",
        "needle": "        return int(status), str(text), _CIHeaders(hdrs or {})\n",
        "broken": (
            "        return int(status), str(text), dict(hdrs or {})"
            "   # NEGATIVE CONTROL：回放时再降级一次\n"
        ),
        "guard": (
            "tests/test_header_case_guard.py::"
            "test_dedup_replay_does_not_downgrade_headers_again"
        ),
        "why": (
            "上游刚换成 _CIHeaders，去重回放这里再 dict() 一次就把类型丢回去 —— "
            "只修一处等于漏一条通道；这条锚点专门咬「修了一半」"
        ),
    },
    {
        "id": "ci_headers_is_not_a_dict_subclass",
        "target": "src/vulnclaw/core/utils.py",
        "needle": "class _CIHeaders(dict):\n",
        "broken": "class _CIHeaders(object):  # NEGATIVE CONTROL：不再是 dict 子类\n",
        "guard": (
            "tests/test_header_case_guard.py::"
            "test_ci_headers_is_a_dict_subclass_and_keeps_eq"
        ),
        "why": (
            "下游 80 处 isinstance(resp[2], dict)（含 tests/test_vulnspec.py:88 硬断言与 "
            "vulnspec/runner.py:956 显式报错）；换成 UserDict 之类的 MutableMapping 包装会把"
            "这些点全部打断 —— 这类「继承关系」只能靠结构断言守"
        ),
    },
    {
        "id": "recon_relative_links_dropped",
        "target": "src/vulnclaw/modules/recon.py",
        "needle": "                full = urljoin(url, h)\n",
        "broken": "                continue  # NEGATIVE CONTROL：退回丢弃纯相对链接\n",
        "guard": (
            "tests/test_recon_relative_links_guard.py::"
            "test_relative_links_enter_endpoint_pool_with_their_params"
        ),
        "why": (
            "真实靶场实测（probe_recon_relurl.py，唯一变量=这个分支）：testasp 端点 1→24 / "
            "带参 0→22，Altoro 11→33；退回 continue 后端点池只剩 seed 自身 ⇒ "
            "phases_recon 参数 0 个 ⇒ 任务全打根路径 ⇒ XSS 引擎 0 次 check"
        ),
    },
    {
        "id": "recon_origin_gate_removed",
        "target": "src/vulnclaw/modules/recon.py",
        "needle": (
            "            if urlparse(full).netloc != base.netloc:\n"
            "                continue\n"
        ),
        "broken": "            pass  # NEGATIVE CONTROL：删掉统一同源闸门\n",
        "guard": (
            "tests/test_recon_relative_links_guard.py::test_cross_host_is_still_rejected"
        ),
        "why": (
            "协议相对链接 //<cross-host>/steal 以 / 开头 ⇒ 落进 startswith('/') 分支 ⇒ "
            "urljoin 成跨域绝对地址；该分支原本没有 netloc 比对（只有 startswith('http') "
            "那条有）⇒ 放宽 else 分支时必须补统一闸门，否则同源只被两条路里的一条守住。"
            "2026-11-04 实弹复跑发现原守卫没有牙齿：跨源目标用的是 evil.example.com，"
            "既不可达又落在 ALLOWED_SCOPE 之外（core/utils.py 抛 ScopeGuardError），"
            "于是「字符串不在 keys 里」在变异前后恒真。现改用第二个 127.0.0.1 端口当跨源目标"
            "（真跨源 + 回环豁免 scope ⇒ 真可达），判据升级为「跨源服务器被请求次数必须为 0」"
        ),
    },
    {
        "id": "generic_except_counts_self_inflicted",
        "target": "src/vulnclaw/core/utils.py",
        "needle": (
            "            if not _is_self_inflicted_error(e):\n"
            "                note_target_fail(url)\n"
        ),
        "broken": "            note_target_fail(url)  # NEGATIVE CONTROL：退回无差别计数\n",
        "guard": (
            "tests/test_self_inflicted_breaker_guard.py::"
            "test_generic_except_guards_the_failure_counter"
        ),
        "why": (
            "三个靶场独立复现：租约归零关掉共享会话 ⇒ 0.5s 内 27 条 Session is closed "
            "全被计成目标失败 ⇒ 打到阈值 25 熔断 60s ⇒ phases_executor 判 "
            "evidence_starved:breaker 直接 return None ⇒ sqli/xss/cmdi/idor 全 ran=0"
        ),
    },
    {
        "id": "set_cookie_expires_comma_splits",
        "target": "src/vulnclaw/engines/http_engines.py",
        "needle": "        return parse_set_cookie_header(set_cookie)\n",
        "broken": "        return [c.strip() for c in set_cookie.split(',') if '=' in c]  # NEGATIVE CONTROL\n",
        "guard": "tests/test_set_cookie_parse_guard.py::test_engine_parse_set_cookie_keeps_expires_cookie_intact",
        "why": (
            "退回 `set_cookie.split(',')` 后，`Expires=Wed, 21 Oct 2026 07:28:00 GMT` 的日期逗号"
            "会把一条带全 Secure+HttpOnly+SameSite 的 cookie 切成两段，前半段看不到属性 ⇒ "
            "消费方报三条误报。判据必须看「属性是否真的缺失」，不能看「切出几段」。"
        ),
    },
    {
        "id": "meta_refresh_requires_url_kw",
        "target": "src/vulnclaw/engines/http_engines.py",
        "needle": '            \'<meta\\\\s+http-equiv=["\\\\\\\']refresh["\\\\\\\']\\\\s+content=["\\\\\\\']\\\\s*\\\\d+\\\\s*;\\\\s*((?:https?:)?//[^"\\\\\\\']+)["\\\\\\\']\',\n',
        "broken": '            \'<meta\\\\s+http-equiv=["\\\\\\\']refresh["\\\\\\\']\\\\s+content=["\\\\\\\'][^"\\\\\\\']*url=([^"\\\\\\\']+)\',\n',
        "guard": "tests/test_false_positive_guards.py::test_meta_refresh_catches_bare_url",
        "why": 'meta refresh 只认 `url=` 时 `content="0; http://evil"` 抓不到——真实站点两种写法都常见，这是规格缺口而不是风格差异。',
    },
    {
        "id": "redirect_param_bare_substring",
        "target": "src/vulnclaw/engines/http_engines.py",
        "needle": '            if not token or token in self._WEAK_REDIRECT_WORDS:\n                continue\n',
        "broken": '            if not token:  # NEGATIVE CONTROL: 去掉弱语义词分层\n                continue\n',
        "guard": "tests/test_false_positive_guards.py::test_weak_words_only_match_whole_name",
        "why": '把弱语义词重新放进子词匹配，`pageSize` / `target_id` / `view_count` 会再次命中，每个都白打 31 条重定向 payload。',
    },
    {
        "id": "html_comment_bare_marker",
        "target": "src/vulnclaw/engines/http_engines.py",
        "needle": '        leaked = self._comment_leaks_info(text)\n',
        "broken": '        leaked = "<!--" in (text or "")  # NEGATIVE CONTROL: 退回出现即报\n',
        "guard": "tests/test_false_positive_guards.py::test_info_leak_is_silent_for_useless_comments_end_to_end",
        "why": '`<!--` 出现即报会让三靶场里 15 条纯导航注释各报一条 Low；判据必须是「注释正文里有可被利用的信息」。',
    },
    {
        "id": "express_bare_substring",
        "target": "src/vulnclaw/engines/deserialization.py",
        "needle": '        (r\'(?:express\\s*\\(|require\\([\\\'"]express[\\\'"]\\)|from\\s+[\\\'"]express[\\\'"]\'\n         r\'|express\\.(?:Router|json|urlencoded|static)|app\\.use\\(\\s*express)\',\n         \'Node.js Express 框架\'),\n',
        "broken": "        (r'express',  # NEGATIVE CONTROL: 退回裸子串\n         'Node.js Express 框架'),\n",
        "guard": "tests/test_false_positive_guards.py::test_legal_boilerplate_is_not_express",
        "why": "裸 `express` 会让 BSD 免责声明 'either express or implied' 报出 Medium 反序列化 finding，并把栈判成 node。",
    },
    {
        "id": "coverage_never_ran_silently_dropped",
        "target": "src/vulnclaw/runners/scan_runner.py",
        "needle": '            _cov = _cv(engine_fullset=(_pfs(_pf) or None))\n',
        "broken": "            _cov = _cv()  # NEGATIVE CONTROL: 退回不传 fullset\n",
        "guard": "tests/test_coverage_gap_disclosure_guard.py::test_cli_discloses_profile_never_ran_when_claim_is_blocked",
        "why": "退回不带 fullset 的 `_cv()` 后 never_ran 恒空，终端只剩「失败引擎 N 个」；实测一次 testasp fast 扫描全集口径 62 个、档位口径 1 个（log4shell），真缺口就这么被噪音盖掉。",
    },
    {
        "id": "coverage_evidence_drops_profile_scope",
        "target": "src/vulnclaw/core/report_generator.py",
        "needle": '        return coverage_verdict(engine_fullset=(_fullset or None))\n',
        "broken": "        return coverage_verdict()  # NEGATIVE CONTROL: 丢掉档位 fullset\n",
        "guard": "tests/test_coverage_gap_disclosure_guard.py::test_coverage_evidence_passes_profile_fullset",
        "why": "报告层同样不传 fullset ⇒ 本文件 :2379 与 :2572 两段 never_ran 展示回到死代码状态（声明了、接了、永远为空），Markdown/HTML 报告重新变成只印「失败引擎」。",
    },
    {
        "id": "call_site_arg_out_of_scope",
        "target": "src/vulnclaw/core/report_generator.py",
        "needle": "    if not manifest or not manifest.get('clues'):\n        cov = _coverage_evidence(report_data)\n",
        "broken": "    if not manifest or not manifest.get('clues'):  # NEGATIVE CONTROL\n        cov = _coverage_evidence(enhanced_report)  # NEGATIVE CONTROL\n",
        "guard": "tests/test_coverage_gap_disclosure_guard.py::test_call_site_args_are_in_scope",
        "why": "在 render_review_section(report_data) 里把实参写成 enhanced_report（那是 render_html 的形参）⇒ NameError。与 2026-11-04 那次方向相反但同类：名字跨作用域拿错。",
    },
    {
        "id": 'crawler_single_retry_regression',
        "target": 'src/vulnclaw/ai/orchestration/phases/phases_recon.py',
        "needle": '            for _attempt, _wait in enumerate((0,) + _retry_waits, start=1):\n',
        "broken": '            for _attempt, _wait in enumerate((0,), start=1):  # NEGATIVE CONTROL: 退回单次重试\n',
        "guard": 'tests/test_crawler_retry_guard.py::test_retry_count_is_three',
        "why": '退回单次裸会话重试后，瞬时网络窗口超时（2026-11-04 Altoro 实测第 1 次重试 Timeout、第 3 次才拿到 35 端点）会直接把端点池留成 0，真值全部漏报。',
    },
    {
        "id": 'dedup_ignores_channel',
        "target": 'src/vulnclaw/ai/orchestration/bandit.py',
        "needle": '    channel = str(task_data.get("source") or task_data.get("type") or "")\n',
        "broken": '    channel = ""  # NEGATIVE CONTROL: 忽略 channel 维度\n',
        "guard": 'tests/test_dedup_channel_guard.py::test_channel_differs_on_source',
        "why": 'key_from_task 不含 channel 时，参数级与端点级任务共享 (target,param,engines[0]) 就互相静默吞噬、先入队者胜；实测曾让端点级 bundle 全灭（taskgen 8 红）。',
    },
    {
        "id": 'budget_floor_removed',
        "target": 'src/vulnclaw/core/utils.py',
        "needle": '    if _HTTP_REQ_COUNT.get(host, 0) >= budget:\n        if (\n            _eff_engine in _CORE_ATTACK_ENGINES\n            and _budget_floor_applies(url)\n            and _HTTP_FLOOR_COUNT.get(host, 0) < _budget_floor_limit(budget)\n        ):\n            return False\n        return True\n    return False\n',
        "broken": '    if _HTTP_REQ_COUNT.get(host, 0) >= budget:  # NEGATIVE CONTROL: 去掉保底池\n        return True\n    return False\n',
        "guard": 'tests/test_budget_floor_guard.py::test_core_engine_passes_when_regular_budget_exhausted',
        "why": '去掉保底池后常规预算一耗尽就全拦，核心引擎（sqli/xss/cmdi/weak_credential/idor/log4shell/deserialization）在预算 2000 的 fast 档尾部直接 ran=0。',
    },
    {
        "id": 'crawler_failure_recorded_as_page',
        "target": 'src/vulnclaw/modules/recon.py',
        "needle": '        if not status or status <= 0:\n',
        "broken": '        if status is None:  # NEGATIVE CONTROL: 传输失败被当成空页面\n',
        "guard": 'tests/test_crawler_fetch_failure_guard.py::test_transport_failure_is_not_recorded_as_page',
        "why": (
            '退回旧判据后 `async_get` 的 `(0, "[REQUEST-FAILED] …", {})` 会被'
            '当成「抓到一张没链接的页面」登记进 results ⇒ 端点池塌成种子自己，'
            '且 `_fetch_failed` 不再递增、告警消失（实测 testasp 23 端点塌成 1、'
            '参数 21 塌成 0，日志里却看不出来）。'
        ),
    },
    {
        "id": 'agent_node_findings_dropped_on_cancel',
        "target": 'src/vulnclaw/ai/dispatcher.py',
        "needle": '                        findings = self._merge(findings, f)\n                        await _flush()\n',
        "broken": '                        findings = self._merge(findings, f)  # NEGATIVE CONTROL: 退回只收尾落盘\n',
        "guard": 'tests/test_agent_node_cancel_flush.py::test_findings_flushed_before_cancellation',
        "why": (
            '退回「整轮跑完才 update」后，900s 预算中途抛的 CancelledError'
            '（BaseException，`except Exception` 抓不到）会让已收集的发现随协程销毁'
            '一起蒸发 —— testasp 实测丢 10 条 security_headers（引擎 23:04:36 返回、'
            '23:06:53 才取消）。orchestrator.py 2026-09-21 那次 P0（44 命中→22 报告）'
            '是同一条路径：当时只把 bridge_into 挪进 finally，可它桥的是空快照。'
        ),
    },
    {
        "id": 'bridge_into_skips_verify_queue',
        "target": 'src/vulnclaw/ai/dispatcher.py',
        "needle": '                pending_list.append(f)\n                enqueued += 1\n',
        "broken": '                pass  # NEGATIVE CONTROL: 只入库不入队\n',
        "guard": 'tests/test_agent_node_cancel_flush.py::test_bridge_into_enqueues_and_bumps',
        "why": (
            '副 agent 的发现若不进 `_pending_verify`，就永远拿不到交叉验证 —— '
            '与主链路 phases_executor._execute_global_scan（入库+入队+记账三件套）'
            '不一致，且 `queued_for_verify` 上看不出它们来过。'
        ),
    },
)


# ============================================================
# 静态层：锚点校验（默认跑，秒级）
# ============================================================
def _normalize(text: str) -> tuple[str, bool]:
    """把 CRLF 归一化成 LF；返回 (归一化文本, 原本是否 CRLF)。

    **这一步是 2026-11-03 复核的直接教训**：`scripts/predicate_mutation.py` 全文 CRLF，
    而一次性脚本用 `\\n` 拼 needle，`needle in text` 永远 False ⇒ 脚本只打一行
    ANCHOR_NOT_FOUND 就跳过，看起来"跑过了"。
    """
    is_crlf = "\r\n" in text
    return (text.replace("\r\n", "\n") if is_crlf else text), is_crlf


def find_anchor(text: str, needle: str) -> int:
    """返回归一化后可匹配的次数。0 = 锚点腐烂，>1 = 锚点有歧义（两种都不能用来做负向对照）。"""
    norm, _ = _normalize(text)
    return norm.count(needle.replace("\r\n", "\n"))


def _case_ids() -> list[str]:
    return [c["id"] for c in CASES]


def _collect_test_names(path: pathlib.Path) -> set[str]:
    """把测试文件里的**完整可用选择器**全收出来，用于校验 guard 选择器还在。

    只收「pytest 真的能解析到」的形状：
      - 模块级函数 → `test_foo`（类里的同名函数**不算**，`File::test_foo` 会 rc=4）
      - 测试类     → `TestFoo`
      - 类方法     → `TestFoo::test_bar`（单独写 `test_bar` 也不算）

    首版用 `ast.walk` 把所有 `test_*` 一律收进一个扁平集合，于是
    `tests/test_target_lab.py::test_start_stop_sqli`（少了 `TestTargetLabLifecycle::`）
    被判定为「存在」，实弹层却直接 `ERROR: not found` + rc=4 —— 而 rc=4 被
    `assert red` 当成「守卫变红了」的**通过**。静态层自己把这类错误放过去了，
    所以它必须精确到完整选择器，不能比对的只是叶子名。
    """
    selectors: set[str] = set()
    try:
        tree = ast.parse(path.read_bytes().decode("utf-8-sig"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return selectors
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            selectors.add(node.name)
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            selectors.add(node.name)
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test"):
                    selectors.add(f"{node.name}::{sub.name}")
    return selectors


class TestRegistryIsComplete:
    """④ 注册表本身不能变成"垃圾桶"或"空转"。"""

    def test_registry_is_substantial(self):
        assert len(CASES) >= MIN_CASES, (
            f"负向对照只有 {len(CASES)} 条（门槛 {MIN_CASES}）⇒ 有人在删 case。"
            " 删 case 等于把「守卫被打死过」的记录一起删掉。"
        )

    def test_case_ids_are_unique(self):
        ids = _case_ids()
        dup = sorted({i for i in ids if ids.count(i) > 1})
        assert not dup, f"case id 重复：{dup}（-k 会同时选中多条）"

    def test_every_case_has_a_reason(self):
        thin = [c["id"] for c in CASES if len(c.get("why", "")) < 20]
        assert not thin, (
            f"这些 case 没写清「守的是什么」：{thin}\n"
            "  ⇒ 理由太短的 case 无法区分「真的守住了缺陷」与「随便改了一段」"
        )


class TestAnchorsAreAlive:
    """⚠️ 本类是整个文件里最重要的一层：拦「锚点腐烂」。

    一个失效的负向对照比没有负向对照更危险 —— 它给出"已验证"的错觉。
    2026-11-03 就是这么踩的：2 个脚本因 CRLF 匹配不上，静默跳过。
    """

    @pytest.mark.parametrize("case", CASES, ids=_case_ids())
    def test_target_file_exists(self, case):
        p = ROOT / case["target"]
        assert p.is_file(), f"{case['id']}：目标文件不存在 {case['target']}"

    @pytest.mark.parametrize("case", CASES, ids=_case_ids())
    def test_anchor_exists_and_is_unique(self, case):
        p = ROOT / case["target"]
        text = p.read_bytes().decode("utf-8-sig")
        n = find_anchor(text, case["needle"])
        assert n == 1, (
            f"{case['id']}：锚点在 {case['target']} 里出现 {n} 次（必须恰好 1 次）。\n"
            f"  needle = {case['needle']!r}\n"
            "  ⇒ 0 次 = 实现改了，这条负向对照已经失效（会静默跳过）；\n"
            "     >1 次 = 锚点有歧义，replace 可能改到错的地方。\n"
            "  两种都必须先修锚点，不能让它带着失效的 case 继续「看起来已验证」。"
        )

    @pytest.mark.parametrize("case", CASES, ids=_case_ids())
    def test_broken_text_actually_differs(self, case):
        assert case["broken"] != case["needle"], (
            f"{case['id']}：broken 与 needle 相同 ⇒ 这条 case 什么也没改，必然恒绿"
        )

    @pytest.mark.parametrize("case", CASES, ids=_case_ids())
    def test_guard_selector_still_resolves(self, case):
        """守卫测试名还在 —— 防止改了测试名之后 case 变成"跑一个不存在的节点"。"""
        guard = case["guard"]
        rel, _, selector = guard.partition("::")
        p = ROOT / rel
        assert p.is_file(), f"{case['id']}：守卫文件不存在 {rel}"
        if not selector:
            return
        names = _collect_test_names(p)
        assert names, f"{case['id']}：{rel} 里一个 test 都没解析出来（AST 扫描失效？）"
        assert selector in names, (
            f"{case['id']}：守卫节点 {selector!r} 不是一个能解析的选择器。\n"
            f"  可用的有：{sorted(names)[:6]} …\n"
            "  ⇒ 少了类名前缀（`File::test_x` 而实际是 `File::TestClass::test_x`）在这里就红，\n"
            "     否则实弹层会 rc=4（ERROR: not found），而 rc=4 会被 `assert red` 当成\n"
            "     「守卫变红了」的**通过** —— 负向对照自己变成装饰品。"
        )


# ============================================================
# 实弹层：默认跳过，RUN_NEGATIVE_CONTROLS=1 才真跑
# ============================================================
class TestVerdictClassification:
    """`classify_rc` 自己的负向对照 —— 判据错了，整层都白跑。

    2026-11-03：`red` 写成 `rc != 0`，于是 `rc=4`（`ERROR: not found`，一条都没跑）
    被当成「守卫被打红了」。这个类的存在就是为了让那种改法立刻变红。
    """

    def test_only_rc_one_counts_as_red(self):
        assert classify_rc(1) == "RED"

    def test_green_is_not_red(self):
        assert classify_rc(0) == "GREEN"

    def test_usage_and_collection_errors_are_not_red(self):
        assert classify_rc(4) == "USAGE_ERROR"
        assert classify_rc(5) == "NO_TESTS"
        assert classify_rc(2) == "INTERRUPTED"
        assert classify_rc(3) == "INTERNAL_ERROR"

    def test_timeout_is_not_red(self):
        assert classify_rc(None) == "UNEXPECTED_RC_None"
        assert classify_rc(None) != "RED"

    def test_every_non_one_verdict_fails_the_live_assertion(self):
        """把「红」的定义钉死：只有 RED 为真，其它全为假。"""
        for rc in (0, 2, 3, 4, 5, None, 99):
            assert (classify_rc(rc) == "RED") is False, f"rc={rc} 被误判成 RED"


#: 跨进程互斥锁文件。放在 gitignore 的运行时目录里，不会污染工作树。
#: 2026-11-04：没有这把锁时，两个并发实弹进程互踩，把
#: `scripts/predicate_mutation.py` 的变异永久写进仓库两次。
MUTATION_LOCK_PATH = ROOT / "_runtime_cache" / ".negative_controls.lock"

#: 拿不到锁时最多等多久（秒）。
#:
#: **这个数不是「排队耐心」，是「检测窗口」** —— 同一进程内 case 串行执行，
#: 锁在 case 之间就释放了，正常情况下永远不会等。真正会撞上的只有「另一个
#: pytest 进程正在跑」，那时要的是**立刻炸**并说清原因，不是默默排 15 分钟的队。
#:
#: 而且它必须让 `LOCK_WAIT_SECONDS + 单条 case timeout` 小于 pytest 全局
#: `timeout = 180`（pyproject.toml）：5 + 150 = 155 < 180，留出取消与恢复的余量。
#: 2026-11-05 实测：把它设成 900 时，锁竞争会让外层 180s 先杀进程，`finally`
#: 来不及执行 —— 正是本文件开篇骂的那个「会改源码的测试反而成了唯一能留残骸的东西」。
LOCK_WAIT_SECONDS = 5


class MutationLockBusy(RuntimeError):
    """另一条负向对照正在变异源码 —— 同一时刻只允许一个变异窗口存在。"""


class mutation_lock:
    """跨进程互斥：保证同一时刻只有一个进程处于「源码被改过」的状态。

    为什么必须是**文件锁**而不是进程内 `threading.Lock`：
    `run_case` 会 `subprocess.run` 起一个 pytest 子进程，而 xdist 的
    `--dist load` 会把同一个测试文件拆到多个 worker 进程里并行跑。进程内
    锁对它们完全无效，只有跨进程的内核级锁才拦得住。

    实现用 `msvcrt.locking`（Windows）/ `fcntl.flock`（POSIX），两者都是
    **按字节区间**加锁，所以锁文件不需要有内容，`seek(0)` + 锁 1 字节即可。
    在 Windows 上实测（同一进程内两个句柄也一样会被挡）：
    `FIRST ACQUIRED` / `SECOND_SAME_PROC_DIFF_HANDLE BLOCKED:13`。
    """

    def __init__(self, timeout: float = LOCK_WAIT_SECONDS, path: pathlib.Path | None = None):
        self.timeout = timeout
        self.path = path or MUTATION_LOCK_PATH
        self._fh = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self.path, "a+b")
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                self._acquire(fh)
            except OSError:
                if time.monotonic() >= deadline:
                    fh.close()
                    raise MutationLockBusy(
                        f"等了 {self.timeout:.0f}s 仍拿不到 {self.path.name} ——"
                        "另一个负向对照进程正在变异源码。"
                        "先确认没有别的 pytest 在跑，再用 `--dist loadfile` 重跑；"
                        "硬并行会把脚本里不存在的行号写进仓库（2026-11-04 已发生过两次）。"
                    ) from None
                time.sleep(0.2)
                continue
            self._fh = fh
            return self

    @staticmethod
    def _acquire(fh) -> None:
        fh.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:  # pragma: no cover - 本仓在 Windows 上开发，POSIX 走另一条锁
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    @staticmethod
    def _release(fh) -> None:
        fh.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def __exit__(self, *exc):
        fh, self._fh = self._fh, None
        if fh is None:
            return False
        try:
            self._release(fh)
        finally:
            fh.close()
        return False


class TestMutationLockHasTeeth:
    """锁自己的负向对照 —— 锁不拦人的话，上面那段血账还会重演。

    2026-11-04：两个进程同时 write-broken/restore，把
    `scripts/predicate_mutation.py` 的变异永久写进仓库两次。当时的判断依据是
    「残留行号一直在漂」（`:552` → `:628` → `:597`）—— 那就是活变异窗口的指纹。
    """

    def test_second_acquirer_is_blocked_while_first_holds(self, tmp_path):
        """同一时刻只允许一个变异窗口 —— 这条断言才是锁的牙齿。

        注意这里必须用**两个独立句柄**去试：Windows 的 `msvcrt.locking` 是按
        字节区间加锁的，同进程第二个句柄也会被挡（实测 `BLOCKED:13`）。
        如果哪天有人把它换成 `threading.Lock`，跨进程就失效了 —— 但那不会让
        本用例变红（同进程仍然互斥）。所以下面还有一条**子进程**用例。
        """
        lock_file = tmp_path / "mut.lock"
        with mutation_lock(path=lock_file):
            with pytest.raises(MutationLockBusy):
                # 0 秒超时 = 立刻判定「有人在用」，不要在这里等 15 分钟
                with mutation_lock(timeout=0, path=lock_file):
                    raise AssertionError("第二个变异窗口竟然拿到了锁")

    def test_lock_is_released_after_the_window(self, tmp_path):
        """窗口结束后必须能再拿到 —— 否则第一条 case 跑完就永久卡死。"""
        lock_file = tmp_path / "mut.lock"
        with mutation_lock(path=lock_file):
            pass
        with mutation_lock(timeout=0, path=lock_file):
            pass

    def test_lock_is_released_even_when_the_body_raises(self, tmp_path):
        """变异中途抛异常也必须释放 —— 否则一次崩溃就让整个套件卡死到超时。"""
        lock_file = tmp_path / "mut.lock"
        with pytest.raises(ZeroDivisionError):
            with mutation_lock(path=lock_file):
                1 / 0
        with mutation_lock(timeout=0, path=lock_file):
            pass

    def test_another_process_cannot_enter(self, tmp_path):
        """真跨进程：子进程必须拿不到锁。这是 `threading.Lock` 挡不住的那一类。"""
        lock_file = tmp_path / "mut.lock"
        child = (
            "import sys; sys.path.insert(0, {root!r});"
            "from tests.test_negative_controls import mutation_lock, MutationLockBusy;"
            "import pathlib;"
            "enter = lambda: mutation_lock(timeout=0, path=pathlib.Path({lock!r}));\n"
            "try:\n"
            "    with enter():\n"
            "        print('ACQUIRED')\n"
            "except MutationLockBusy:\n"
            "    print('BLOCKED')\n"
        ).format(root=str(ROOT), lock=str(lock_file))
        with mutation_lock(path=lock_file):
            proc = subprocess.run(
                [sys.executable, "-X", "utf8", "-c", child],
                # stdin=DEVNULL：pytest capture 下 std 句柄失效（WinError 6 根因）
                cwd=str(ROOT), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=120,
            )
        assert "BLOCKED" in (proc.stdout or ""), (
            "子进程在锁被持有期间仍然进去了 ⇒ 这把锁只在本进程有效，"
            f"跨进程互斥已失效。stdout={proc.stdout!r} stderr={proc.stderr[-800:]!r}"
        )

    def test_run_case_holds_the_lock_while_mutating(self):
        """把锁挂到 `run_case` 上的那一行，必须有测试守着。

        做法：在 `run_case` 的变异窗口里，从外部再抢一次锁，必须被挡。
        用真实 case（最快的那条）成本太高，这里改成直接读源码结构 +
        用一条只改临时文件的合成 case 走完 `run_case` 的完整路径。
        """
        fake_dir = ROOT / "_runtime_cache" / "tmp" / "negctl_lock_probe"
        fake_dir.mkdir(parents=True, exist_ok=True)
        fake = fake_dir / "victim.py"
        try:
            fake.write_text("VALUE = 1\n", encoding="utf-8", newline="\n")
            case = {
                "id": "lock_probe_synthetic",
                "target": str(fake.relative_to(ROOT)),
                # 守卫用一条**必绿**的测试：我们只关心「变异期间锁被持有」，
                # 不关心这条合成 case 能不能把守卫打红。
                "needle": "VALUE = 1\n",
                "broken": "VALUE = 2  # NEGATIVE CONTROL\n",
                "guard": "tests/test_negative_controls.py::TestVerdictClassification::test_green_is_not_red",
                "why": "合成 case：只为验证 run_case 在变异窗口内持有锁",
            }
            # 先把锁抢过来，再让 run_case 去跑 —— 它必须因为拿不到锁而失败，
            # 这反过来证明「它确实会去拿锁」。
            # `lock_timeout=0` 是关键：默认要等 900s，而 pytest 全局 timeout=180，
            # 外层会先杀掉本进程，`finally` 来不及跑 —— 那正是本文件开篇骂的那个坑。
            with mutation_lock(timeout=0):
                with pytest.raises(MutationLockBusy):
                    run_case(case, timeout=60, lock_timeout=0)
            assert fake.read_text(encoding="utf-8") == "VALUE = 1\n", (
                "合成 case 没能原样恢复 —— run_case 的 finally 出问题了"
            )
        finally:
            for p in fake_dir.glob("*"):
                p.unlink()
            if fake_dir.exists() and not any(fake_dir.iterdir()):
                fake_dir.rmdir()


def _pytest_cmd(guard: str) -> list[str]:
    return [
        sys.executable, "-X", "utf8", "-m", "pytest", guard,
        "-q", "--tb=line", "-p", "no:cacheprovider",
    ]


def classify_rc(rc: int | None) -> str:
    """把 pytest 退出码翻译成「这条负向对照到底有没有被守住」。

    只有 **rc == 1（有用例失败）** 才算守卫真的被打红：
      - 0 = 全绿 ⇒ 守卫是装饰品
      - 2 = 中断 / 3 = 内部错误 / 4 = 用法错误 / 5 = 一条都没收集到
        ⇒ 这几种都不是「守卫发现了问题」，而是**守卫自己没跑起来**。

    2026-11-03 的坑：`tests/test_target_lab.py::test_start_stop_sqli` 少了类名，
    pytest 直接 `ERROR: not found` + rc=4；当时判据写的是 `rc != 0`，
    于是 rc=4 被当成「红」⇒ **一条根本没执行的负向对照"通过"了**。
    """
    if rc == 1:
        return "RED"
    if rc == 0:
        return "GREEN"
    return {2: "INTERRUPTED", 3: "INTERNAL_ERROR", 4: "USAGE_ERROR", 5: "NO_TESTS"}.get(
        rc, f"UNEXPECTED_RC_{rc}"
    )


def run_case(case: dict, timeout: int = 150, lock_timeout: float = LOCK_WAIT_SECONDS) -> dict:
    """真改文件 → 跑守卫 → 断言红 → 字节级恢复 → 核对 sha256。

    **单条 case 的 timeout 必须显著小于 pytest 全局 `timeout = 180`**（`pyproject.toml`）。
    2026-11-03 的真实事故：这里原本写 `timeout=600`，比全局 180 还大 ⇒ 外层先超时，
    pytest 用 thread 方法中断本进程时，`finally` 来不及执行（或者刚恢复一半），
    `scripts/predicate_mutation.py` 就带着一处 `# NEGATIVE CONTROL` 活了下来。
    **一个「会改源码的测试」的预算必须小于它自己被杀的预算**，否则它就是这个仓库
    里唯一能留下残骸的东西。

    恢复放在 finally 里；此外 `TestLiveRunLeavesNoResidue` 在整套跑完后会全仓扫一遍
    `NEGATIVE CONTROL` / `_negctl_`，作为最后一道网。
    """
    target = ROOT / case["target"]

    # 锁必须在**读原字节之前**拿：否则 A 可能把 B 变异后的内容当成原文，
    # 恢复时反而把变异固化下来（2026-11-04 两次真损坏就是这么来的）。
    with mutation_lock(timeout=lock_timeout):
        original = target.read_bytes()
        sha_before = hashlib.sha256(original).hexdigest()

        text = original.decode("utf-8", errors="surrogateescape")
        norm, is_crlf = _normalize(text)
        needle = case["needle"].replace("\r\n", "\n")
        if norm.count(needle) != 1:
            raise AssertionError(
                f"{case['id']}：锚点匹配 {norm.count(needle)} 次，拒绝执行（先跑锚点校验）"
            )

        patched = norm.replace(needle, case["broken"].replace("\r\n", "\n"), 1)
        if is_crlf:
            patched = patched.replace("\n", "\r\n")

        rc = None
        out = ""
        timed_out = False
        try:
            target.write_bytes(patched.encode("utf-8", errors="surrogateescape"))
            proc = subprocess.run(
                _pytest_cmd(case["guard"]),
                cwd=str(ROOT),
                stdin=subprocess.DEVNULL,  # WinError 6 根因绕开
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env={**os.environ, "AI_PROBE_ENABLED": "0", "XSS_BROWSER_VERIFY": "0"},
            )
            rc = proc.returncode
            out = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired as exc:
            # 超时不要往外抛：抛出去会让 finally 之外多一层「这是异常还是失败」的歧义，
            # 而且外层 pytest 会把 TimeoutExpired 记成 error 而不是一条可读的负向对照结论。
            timed_out = True
            rc = None
            out = ((exc.stdout or b"").decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")) + (
                (exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            )
        finally:
            # 即使 subprocess 超时/抛异常，也必须把原字节写回去并且当场核对。
            target.write_bytes(original)
            if hashlib.sha256(target.read_bytes()).hexdigest() != sha_before:
                raise AssertionError(
                    f"{case['id']}：恢复失败，{case['target']} 没有回到原字节。"
                    "这是数据损坏级问题，立刻手工 git diff 该文件。"
                )
    # 走到这里说明 finally 里的核对已经通过（恢复失败会直接抛）。
    verdict = "TIMEOUT" if timed_out else classify_rc(rc)
    return {
        "id": case["id"],
        "rc": rc,
        "verdict": verdict,
        "red": verdict == "RED",
        "restored": True,
        "sha": (sha_before[:16], sha_before[:16]),
        "tail": "\n".join([ln for ln in out.splitlines() if ln.strip()][-6:]),
    }


@pytest.mark.skipif(
    not os.environ.get(ENV_FLAG),
    reason=f"实弹负向对照默认不跑（每个 20–450s，全跑 ≈15min）；设 {ENV_FLAG}=1 启用",
)
class TestNegativeControlsActuallyFire:
    """真跑：每条 case 的守卫都必须变红，且源文件 sha256 必须回到原值。"""

    @pytest.mark.parametrize("case", CASES, ids=_case_ids())
    def test_guard_goes_red_and_source_is_restored(self, case):
        result = run_case(case)
        assert result["restored"], (
            f"{case['id']}：源文件没有恢复到原字节 "
            f"({result['sha'][0]} -> {result['sha'][1]}) —— 这比测试红更严重，"
            "先手工核对 git diff，不要继续跑其它 case。"
        )
        assert result["red"], (
            f"{case['id']}：这个守卫在变异后没有真正失败（判定 {result['verdict']}，rc={result['rc']}）。\n"
            f"  why: {case['why']}\n"
            f"  guard: {case['guard']}\n"
            "  ⇒ RED 只认 rc=1。rc=0 是装饰品；rc=4/5 是节点名写错、根本一条没跑；\n"
            "     rc=2/3 是 pytest 自己被打断/内部错误 —— 它们都不算「守卫发现了问题」。\n"
            f"  输出尾部：\n{result['tail']}"
        )


#: 实弹层会在仓库里写这些标记；跑完之后一个都不许剩。
#: 用拼接写出来是故意的 —— 否则本文件自己（注册表里的 broken 字段）就会被扫中。
RESIDUE_MARKERS = ("NEGATIVE" + " CONTROL", "_negctl" + "_")

#: 扫哪些后缀（源码与脚本都会中招，2026-11-03 中的就是 .py）
RESIDUE_SUFFIXES = (".py", ".pyi", ".toml", ".md", ".yaml", ".yml", ".json")
RESIDUE_ROOTS = ("src", "tests", "scripts", "docs")

#: 唯一允许在**正文里提到**这些标记的目录：事故档案。
#:
#: 这不是"放行 docs"，是承认一个事实 —— 记录这场事故的档案必须能写出
#: 「当时留下的是哪种标记」这句话，否则它描述不了自己。
#: 2026-11-04 实测：`docs/records/incidents/2026-11-03-negative-control-live-run-left-mutation-residue.md`
#: 与 `docs/records/incidents/INDEX.md` 都因此被判残留（假红）。
#:
#: 白名单**只放行这一个前缀**，且只对非 `.py` 生效：`docs/reports/` 是脚本生成的、
#: `src/` 与 `tests/` 是代码，它们含标记一律照旧翻红（见
#: `TestResidueScannerHasTeeth::test_markdown_outside_the_incident_archive_is_still_flagged`）。
RESIDUE_ALLOWED_PREFIXES = ("docs/records/incidents/",)


def find_residue_in_py(text: str) -> list[tuple[int, str]]:
    """在**代码层面**找残留标记；字符串字面量里的不算。

    为什么不能用 `marker in text` 一把梭：
      - 本文件把 `# NEGATIVE CONTROL` 写在 `CASES[...]["broken"]` 的字符串里
        —— 那是「说要改什么」，不是「改完没改回来」；
      - `tests/test_rank_wiring_guard.py:238` 有一个 `"asyncio.run(_negctl_disabled_shadow("`
        的字符串字面量，同理。
    纯文本扫会把这两处判成残留 ⇒ 守卫第一次跑就红在自己的注册表上 ⇒ 下一个人
    的选择必然是「把守卫放宽」，而不是「确认仓库真的干净」。这就是守卫变成噪音的路径。

    真正的变异长这样（两条都是**代码**，不是数据）：
      `        slept = wait  # NEGATIVE CONTROL`    ← COMMENT token
      `        _negctl_mod = __import__(spec["module"])` ← NAME token
    所以按 token 类型判定：COMMENT / NAME 里有标记才算残留，STRING 里有标记是数据。
    """
    hits: list[tuple[int, str]] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        # 连 tokenize 都过不去说明文件本身坏了，退回纯文本扫（宁可误报也不漏报）
        return [
            (i, f"（tokenize 失败，退回文本扫描）含 {m!r}")
            for i, line in enumerate(text.splitlines(), 1)
            for m in RESIDUE_MARKERS
            if m in line
        ]
    for tok in tokens:
        if tok.type not in (tokenize.COMMENT, tokenize.NAME):
            continue
        for marker in RESIDUE_MARKERS:
            if marker in tok.string:
                hits.append((tok.start[0], f"{tok.string.strip()[:70]}"))
                break
    return hits


class TestResidueScannerHasTeeth:
    """`find_residue_in_py` 自己的负向对照 —— 默认层跑，秒级。

    这一层的判据比其它守卫更容易写错，因为它必须在「代码里有标记」和
    「字符串里有标记」之间划一条线；划错了不是漏报就是误报，两种都会让
    上一个人做出错误决定：
      - 漏报 ⇒ 残留被当干净提交；
      - 误报 ⇒ 下一个人把守卫删掉。
    """

    def test_comment_marker_is_found(self):
        src = "x = 1\nslept = wait  # NEGATIVE CONTROL\ny = 2\n"
        # COMMENT token 的字符串带前导 `#`，这是 tokenize 的形状，不是判据错。
        assert find_residue_in_py(src) == [(2, "# NEGATIVE CONTROL")]

    def test_identifier_marker_is_found(self):
        src = '_negctl_mod = __import__("m")\n'
        hits = find_residue_in_py(src)
        assert len(hits) == 1 and hits[0][0] == 1

    def test_marker_inside_string_literal_is_not_a_hit(self):
        """注册表里的 `broken` 字段就是这种形状 —— 它是数据，不是残留。"""
        src = 'BROKEN = "    slept = wait  # NEGATIVE CONTROL"\n'
        assert find_residue_in_py(src) == []

    def test_marker_inside_fstring_text_is_not_a_hit(self):
        src = 'msg = f"asyncio.run(_negctl_disabled_shadow(" \n'
        assert find_residue_in_py(src) == []

    def test_clean_file_returns_nothing(self):
        assert find_residue_in_py("def f():\n    return 1\n") == []

    def test_real_repo_file_with_the_registry_is_clean(self):
        """本文件自己必须干净 —— 第一版就是红在这里。"""
        own = pathlib.Path(__file__).read_bytes().decode("utf-8", errors="replace")
        assert find_residue_in_py(own) == [], (
            "本文件（注册表所在文件）被判成有残留 ⇒ 判据把字符串当代码了"
        )


class TestIncidentArchiveAllowance:
    """事故档案必须能写出「当时留下的是 `# NEGATIVE CONTROL`」。

    2026-11-04 实测：这份档案与 `INDEX.md` 都被扫尾层判成残留（假红）。
    放行它们不能顺手把 `docs/` 整体放过 —— 那等于把「报告里混进变异标记」
    这一整类真实风险一起放掉。所以白名单只认**一个前缀**、只对非 `.py` 生效，
    并且下面三条用例把边界钉死。
    """

    def test_incident_archive_prefix_is_the_only_allowed_one(self):
        assert RESIDUE_ALLOWED_PREFIXES == ("docs/records/incidents/",), (
            "白名单被扩大了。除事故档案外，任何目录都不该允许在正文里写变异标记 —— "
            "docs/reports/ 是脚本生成的、src/ 是源码，它们含标记就是真残留。"
        )

    def test_markdown_outside_the_incident_archive_is_still_flagged(self):
        """负向对照：`docs/reports/x.md` 含标记必须仍被判残留。"""
        rel = "docs/reports/SOME_REPORT.md"
        assert not rel.startswith(RESIDUE_ALLOWED_PREFIXES), (
            "白名单把 docs/reports/ 也放过了 ⇒ 脚本生成的报告里混进变异标记就查不出来"
        )

    @staticmethod
    def _allowance_ifs(tree: ast.AST) -> list[ast.If]:
        """按**结构**找出「拿 RESIDUE_ALLOWED_PREFIXES 做 startswith」的 if。

        不能用 `ast.unparse(node.test)` 里找字符串 —— 本测试自己就写着这个常量名，
        会被自己命中（这个坑今晚已经踩过两次：`.main()` 判据、`marker in text`）。
        """
        out: list[ast.If] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.If):
                continue
            test = node.test
            if not isinstance(test, ast.Call) or not test.args:
                continue
            func = test.func
            if not (isinstance(func, ast.Attribute) and func.attr == "startswith"):
                continue
            arg = test.args[0]
            if isinstance(arg, ast.Name) and arg.id == "RESIDUE_ALLOWED_PREFIXES":
                out.append(node)
        return out

    def test_py_files_ignore_the_allowance(self):
        """`.py` 永远走 token 判据，白名单对它无效。

        事故档案里贴的代码片段是 `.md`；一旦有 `.py` 落在 incidents/ 下
        且真的含标记，那它就是源码残留，不能靠目录位置免责。

        判据用 AST 结构而不用字符串匹配：白名单那个 `if` 必须**唯一**，且必须
        落在 `if path.suffix == ".py": ... else: <这里>` 的 else 分支里。
        若有人把它挪到外层（对 `.py` 也生效），结构断言立刻打红。
        """
        own = pathlib.Path(__file__).read_bytes().decode("utf-8", errors="replace")
        tree = ast.parse(own)

        allowance = self._allowance_ifs(tree)
        assert len(allowance) == 1, (
            f"白名单判别出现 {len(allowance)} 次（期望 1 次）⇒ 豁免逻辑被复制或删了，"
            "多处豁免里只要有一处写在 .py 分支外，源码残留就查不出来"
        )
        target = allowance[0]

        py_branch: ast.If | None = None
        for node in ast.walk(tree):
            if not isinstance(node, ast.If):
                continue
            test = node.test
            if not isinstance(test, ast.Compare):
                continue
            operands = [test.left, *test.comparators]
            if any(isinstance(o, ast.Constant) and o.value == ".py" for o in operands):
                py_branch = node
                break
        assert py_branch is not None, "找不到 `if path.suffix == '.py'` 分支 ⇒ 扫描结构变了"

        in_else = any(
            node is target for branch in py_branch.orelse for node in ast.walk(branch)
        )
        assert in_else, (
            "白名单判别不在 `.py` 分支的 else 里 ⇒ 它会连 .py 一起放过，"
            "2026-11-03 那种源码残留（scripts/predicate_mutation.py 带着标记活下来）"
            "就再也查不出来了"
        )


@pytest.mark.skipif(
    not os.environ.get(ENV_FLAG),
    reason=f"实弹扫尾检查只在 {ENV_FLAG}=1 时跑（与实弹层同一开关）",
)
class TestLiveRunLeavesNoResidue:
    """整套实弹跑完后，全仓不许剩下任何变异标记。
    为什么需要这一条：实弹层的恢复写在 `finally` 里，而 `finally` 只在**本进程
    还活着**时才执行。2026-11-03 的真实事故就是外层 pytest 的全局 `timeout=180`
    用 thread 方法中断，`finally` 没来得及跑完，`scripts/predicate_mutation.py`
    带着 `# NEGATIVE CONTROL` 活了下来 —— 而当时的用例只断言"自己这一个文件
    恢复了"，没有任何一条用例负责"整个仓库干净"。

    当前目录下同名的目录/文件不扫（`_runtime_cache/` 本来就是临时区，里面
    保留 `negctl_*.py` 脚本是正常的）。`.py` 走 `find_residue_in_py`（按 token 判，
    字符串字面量不算残留），其它后缀退回纯文本扫。
    """

    def test_no_mutation_markers_left_behind(self):
        offenders: list[str] = []
        scanned = 0
        for root_name in RESIDUE_ROOTS:
            root = ROOT / root_name
            if not root.exists():
                continue
            for path in root.rglob("*"):
                if not path.is_file() or path.suffix not in RESIDUE_SUFFIXES:
                    continue
                if any(part in {"_runtime_cache", "venv", "thirdparty"} for part in path.parts):
                    continue
                try:
                    text = path.read_bytes().decode("utf-8", errors="replace")
                except OSError:
                    continue
                scanned += 1
                rel = path.relative_to(ROOT).as_posix()
                if path.suffix == ".py":
                    for lineno, what in find_residue_in_py(text):
                        offenders.append(f"{rel}:{lineno} 代码里有残留标记 → {what}")
                else:
                    if rel.startswith(RESIDUE_ALLOWED_PREFIXES):
                        continue
                    for marker in RESIDUE_MARKERS:
                        if marker in text:
                            offenders.append(f"{rel} 含 {marker!r}")
                            break

        assert scanned > 800, (
            f"只扫到 {scanned} 个文件 ⇒ 扫描逻辑坏了（本仓 src+tests+scripts+docs 远超此数），"
            "「没扫到」不等于「干净」"
        )
        assert not offenders, (
            "实弹负向对照留下了未回滚的变异 —— 这比测试红严重得多，"
            "因为这些标记会被当成正常源码提交：\n  "
            + "\n  ".join(offenders)
            + "\n\n处理办法：对每个文件 git diff 确认改动范围，"
            "把 `# NEGATIVE CONTROL` 那几行还原（不要整文件 checkout，会丢别的改动）。"
        )
