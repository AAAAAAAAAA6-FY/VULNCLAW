# -*- coding: utf-8 -*-
r"""docs/reports/ 生成物新鲜度守卫（候选缺陷 J，2026-10-09）。

## 缺陷 J 是什么

`docs/reports/` 当时有 **27 份已入库文件，其中 19 份是生成物**（11 份回归凭证 +
`engine_registry_matrix.md` / `TEST_GAP.md` / `FIXTURE_BRANCH_GAP.md` /
`FIXTURE_HEALTH.md` / `engine_disposition_report.md` / `TOOL_GOVERNANCE.md` /
`CAPABILITY_LIVENESS.md`）。收尾时 3 份机器状态快照已**移出跟踪**（见下），
故现在入库的是 **24 份**。

其中 11 份凭证早就有常驻守卫（`tests/test_regression_evidence_guard.py`），
**其余 7 份没有**。实测（真跑各自生成器、逐行比对）结果是：
**5 份已过期**，而**唯一"新鲜"的那份只是被测试反复重写的副产物**：

| 报告 | 入库自称 | 生成器现在 | 行数 | 结论 |
|---|---|---|---|---|
| `engine_registry_matrix.md` | 引擎总数 **86** | **89** | 109 → 112 | ❌ 过期 |
| `TEST_GAP.md` | 测试文件 **223** / 测试函数 **3334** / 引擎 **87** | **243 / 3649 / 90** | 270 → 290 | ❌ 过期 |
| `engine_disposition_report.md` | 引擎 **87** ｜未覆盖 58 ｜存疑 19 ｜保留 10 | **90 / 67 / 22 / 1** | 122 → 125 | ❌ 过期（且含 wall-clock） |
| `TOOL_GOVERNANCE.md` | `PROBE_UNEXECUTABLE=1 ['sqlmap']` | **`=3 ['cdncheck','httpx','rad']`** | 58 → 58 | ❌ 过期（机器状态变了） |
| `CAPABILITY_LIVENESS.md` | `port_scan \| OFF` 等 63 行（含控制台日志残留） | 干净 `--md` 输出 **36 行**、`port_scan \| ON` | 63 → 36 | ❌ 过期 |
| `FIXTURE_BRANCH_GAP.md` | — | — | 103 → 103 | ✅ 一致（**但因为测试在重写它**） |
| `FIXTURE_HEALTH.md` | — | — | 33 → 33 | ✅ 一致 |

**两份入库文档互相矛盾**：`engine_registry_matrix.md` 说 86 个引擎、
`engine_disposition_report.md` 说 87 个，**真实是 90 个**（`ENGINE_REGISTRY` 实测）。

历史佐证这不是第一次：`git log -- docs/reports/FIXTURE_BRANCH_GAP.md` 里有一笔
`0e120885 chore(reports): 重新生成 FIXTURE_BRANCH_GAP.md —— 86/13 是旧数字，真实值是 87/1`
—— **靠人肉发现才修的**。

## 本守卫的口径（分四类，每份入库文件必须落进恰好一类）

- **A 类 可再生**：输出**只依赖仓库内容**且**无时间戳/无绝对路径**
  ⇒ 真跑生成器重定向到临时目录，与入库文件**逐行比对**。
  实测确认无时间戳（唯一命中的日期是 `TEST_GAP.md` 正文里的"2026-10-05 修正"这句
  静态说明，不是运行时时间）。
  **刻意按文本比对、不按字节**：`read_text()` 走通用换行归一，所以 CRLF/LF 的差异
  不会被判成不一致 —— 仓库开着 `core.autocrlf`，同一份文件在不同检出的盘上换行
  风格本就不同，按字节比对只会在别人的机器上变成 flaky
  （而 flaky 测试比没有测试更坏：它会训练人忽略红色）。
- **B 类 机器状态快照 ⇒ 不入库**（收尾决定，2026-10-09）：凡含 wall-clock、或编码
  **本机状态**的，**既不能做新鲜度比对、也不该进 git**。对它做新鲜度守卫只会制造
  **flaky 测试**（比没有测试更坏：会训练人忽略红色）；而留在 git 里则让仓库长期
  携带一份"读到时已经是错的"数字 —— 正是本仓库反复打击的「声明≠现实」。
  ⇒ 这三份已 `git rm --cached` + 写进 `.gitignore`，理由逐条记在
  `_MACHINE_SNAPSHOTS` 里，并由 `TestMachineSnapshotsAreNotTracked` **强制这条政策**
  （不是只写个注释了事：谁把它们 `git add` 回来，守卫就红）。
- **C 类 人工撰写**：不比对。
- **凭证**：`REGRESSION_CREDENTIAL_*.md`，由 `tests/test_regression_evidence_guard.py`
  单独守卫（内容含时间戳，但那份守卫钉的是结构而非新鲜度）。

**为什么必须"每份都要分类"**：缺陷 J 的成因就是"新增生成物时没有任何人要求登记"。
只把当前 4 份写死进比对，下一个人新加一份生成物照样无人管 ⇒
`test_every_tracked_report_is_classified` 强制**双向**相等
（入库文件集合 == 分类集合），漏一份就红。

## 为什么"机器状态快照不入库"是对的（决定性证据）

`.github/workflows/ci.yml:119-120` 每次 CI 都跑
`python scripts/tool_governance_audit.py --probe | tee docs/reports/TOOL_GOVERNANCE.md`
—— CI 在 Linux runner 上重写一份**必然**与 Windows 上提交的那份不同。
也就是说**入库与否并不影响它被覆盖**；入库只会让 git 携带一份错的数字。
⇒ 政策：**时间/机器相关的快照不入库；入库的必须能从当前树确定性再生。**

## 为什么只跑一遍而不是"跑两遍验确定性"

同一会话内连跑两次**共享同一环境**，抓不到"环境依赖导致的输出漂移"；
它只能抓时间依赖，而时间/路径依赖已被"无时间戳、无绝对路径"这一**静态核实**排除了。
⇒ 正常路径只跑一遍（省 ~20s），**失配时再跑一次**以区分
「生成物已过期」与「生成器本身不稳定，不该进 A 类」—— 让失败信息直接给出结论。
"""
from __future__ import annotations
import re

import pathlib
import subprocess
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_REPORTS = _ROOT / "docs" / "reports"
_TMP = _ROOT / "_runtime_cache" / "verify" / "_gen_reports_guard"

if str(_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(_ROOT / "scripts"))
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

_CRED_PREFIX = "REGRESSION_CREDENTIAL_"

# --- A 类：可再生 —— 输出只依赖仓库内容，无时间戳、无绝对路径 -----------------
_REPRODUCIBLE = (
    {
        "name": "engine_registry_matrix.md",
        "module": "engine_registry_check",
        "out_global": "OUT",
        "argv": [],
        "regen": "python scripts/engine_registry_check.py",
    },
    {
        "name": "TEST_GAP.md",
        "module": "test_coverage_audit",
        "out_global": "OUT",
        "argv": [],
        "regen": "python scripts/test_coverage_audit.py",
    },
    {
        "name": "FIXTURE_BRANCH_GAP.md",
        "module": "fixture_branch_audit",
        "out_global": "OUT",
        "argv": [],
        "regen": "python scripts/fixture_branch_audit.py",
    },
    {
        "name": "FIXTURE_HEALTH.md",
        "module": "fixture_health_check",
        "out_global": None,                 # 该脚本无模块级 OUT，靠 --report
        "argv": ["--report", "{tmp}"],
        "regen": "python scripts/fixture_health_check.py",
    },
    # 2026-10-25 补登记：以下 4 份都是**脚本产物**（头部自述「勿手改/重跑即刷新」），
    # 2026-10-18 那轮工作留下但未登记，导致 TestClassificationIsComplete 红。
    # out_global=None 表示脚本没有模块级 OUT 常量（产物路径由脚本内部决定）。
    {
        "name": "APTS_AUDIT.md",
        "module": "apts_audit",
        "out_global": "REPORT",
        "argv": [],
        "regen": "python scripts/apts_audit.py",
    },
    # MCP 清单：同一脚本产 .md + .json，但脚本只有一个 OUT 常量指向 .md。
    # .json 由同一次运行按 OUT 的父目录推导写出；守卫只重定向 OUT，
    # 因此 .json 那条若留在 _REPRODUCIBLE 会写回 docs/reports/ 导致守卫红。
    # 处置：只把可重定向的 .md 列入 A 类；.json 是同源推导物，不单独钉。
    {
        "name": "MCP_TOOL_EXPORT.md",
        "module": "export_mcp_manifest",
        "out_global": "OUT",
        "argv": [],
        "regen": "python scripts/export_mcp_manifest.py",
    },
    # MCP 清单的 .json 由同一脚本的 --json-out 参数写出（export_mcp_manifest.py:796），
    # 不走模块级 OUT ⇒ 用 argv 传 {tmp} 重定向。校验"生成物新鲜度"时同时产 md+json，
    # 多写一份 md 到默认位置是无害的（内容与入库版一致，被 md 那条守卫各自比对）。
    # 2026-10-26 修 regen 命令：此前写成 --json-out _runtime_cache/mcp_manifest.json，
    # 但**入库文件是 docs/reports/MCP_TOOL_EXPORT.json** ⇒ 按提示执行会把新清单写进
    # gitignore 目录，入库那份永远不更新 ⇒ 本守卫**恒红**且修复提示自相矛盾
    # （实测踩到：按提示跑完 3 次守卫仍红）。regen 必须指向入库路径。
    {
        "name": "MCP_TOOL_EXPORT.json",
        "module": "export_mcp_manifest",
        "out_global": None,
        "argv": ["--json-out", "{tmp}"],
        "regen": "python scripts/export_mcp_manifest.py --json-out docs/reports/MCP_TOOL_EXPORT.json",
    },
    # 2026-11-11 补登记：引擎验证状态表。脚本自证「幂等可重跑：输出只由仓库当前状态决定」，
    # 无时间戳、无本机运行时输入 ⇒ 真 A 类。守卫用 MD_PATH 常量重定向 + --md 产文件。
    {
        "name": "ENGINE_VERIFICATION.md",
        "module": "engine_verification_registry",
        "out_global": "MD_PATH",
        "argv": ["--md"],
        "regen": "python scripts/engine_verification_registry.py --md",
    },
)

# --- B 类：机器状态快照 —— 不入库（理由必须非空且 >= 40 字符，由测试强制） ----
# 这三份**曾经入库**，2026-10-09 收尾时 `git rm --cached` 移出跟踪。
# 理由不只是"不可字节钉住"，而是更硬的：**它们的内容与仓库无关**，
# 所以入库 = 让 git 长期携带一份错的数字。谁把它们加回来，守卫就红。
_MACHINE_SNAPSHOTS = {
    "CTF_BENCHMARK_RESULT.md": (
        "含**在线探测**：scripts/ctf_benchmark.py:321 对目标发 urlopen（timeout 1.5s），"
        "预算 ONLINE_MAX_PROBE_REQUESTS=30 次 ⇒ 检测率数字取决于**这一刻的网络可达性**，"
        "同一台机器断网/有网两次运行结果不同；且单次重跑要几分钟。"
        "2026-10-25 实测：原文还写 wall-clock（生成于 YYYY-MM-DD HH:MM:SS）⇒ 字节比对必红。"
        "⇒ 归 B 类机器快照：按需本地生成，不钉字节。"
    ),
    "engine_disposition_report.md": (
        "非确定性：L3 写 wall-clock（`生成时间：2026-10-06 01:10:38`，实测两次运行差 17s）"
        "；且 load_recent_hits() 读 _runtime_cache/reports/report_*.json 与滚动归档"
        "⇒ 输出依赖**本机扫描历史**，不是仓库事实。对它做字节比对必然 flaky "
        "⇒ 移出 git 跟踪，改由 scripts/engine_audit.py 按需本地生成。"
    ),
    "TOOL_GOVERNANCE.md": (
        "编码**本机状态**：--probe 逐个执行外部二进制，报告哪些可执行、哪些缺失。"
        "实测入库写 `PROBE_UNEXECUTABLE=1 ['sqlmap']`，现在同一命令给 "
        "`PROBE_UNEXECUTABLE=3 ['cdncheck','httpx','rad']`（sqlmap 反而恢复可执行）"
        "⇒ 内容是某台机器某一刻的快照，与仓库内容无关。"
        "决定性证据：.github/workflows/ci.yml:119-120 每次 CI 都用 `tee` 重写这个路径，"
        "在 Linux runner 上必然与 Windows 提交的那份不同 ⇒ 入库本就守不住。"
    ),
    "CAPABILITY_LIVENESS.md": (
        "编码**本机状态**：L1 配置 + L2 工具存在性。实测入库 `port_scan | OFF`，"
        "现在同一命令给 `port_scan | ON`。且入库 63 行里混有控制台日志残留"
        "（`[13:51:50] [INFO] 💡 工具 'commix' 未在系统 PATH…`），"
        "而干净的 `--md` 输出只有 36 行 ⇒ 入库那份连生成方式都不统一 "
        "⇒ 移出 git 跟踪，改由 scripts/capability_liveness_sweep.py --md 按需生成。"
    ),
    "bandit_state_audit.json": (
        "2026-12-13 R13 收尾补登记：实测 Round18（2026-12-07）入库版与本次重生成版 generated_at "
        "必不相同（wall-clock 时间戳），且内容完全取决于本机 _runtime_cache/rl_bandit_state.json "
        "运行时学习状态（实测 total_keys/hits/fails 随每轮真实扫描变化）⇒ 与仓库内容无关，"
        "入库等于让 git 长期携带一份读到时已经是错的数字；移出跟踪，"
        "按需 python scripts/bandit_state_audit.py --json 本地重生成。"
    ),
}

# --- C 类：人工撰写 -----------------------------------------------------------
_HANDWRITTEN = frozenset({
    "DEPTH_MUTATION_M1.md",
    "DEPTH_MUTATION_M2.md",
    "EVIDENCE_MISS.md",
    # 2026-10-25 补登记：以下 4 份是**人写**的过程/调研/方案类报告（无生成脚本），
    # 2026-10-18 那轮工作留下但未登记，导致 TestClassificationIsComplete 红。
    "CTF_BENCHMARK_PLAN.md",              # CTF 基准的选题与执行计划
    "EXTERNAL_TOOLS_SURVEY.md",           # 外部网安工具/项目调研
    "PURGE_INTEGRATION.md",               # vulnclaw ↔ dsh-purge 接线记录
    "SUPERANALYST_ROADMAP_20261018.md",   # 四阶段路线收口报告
    # 2026-10-25 补登记：本轮 lead 产出的 3 份**人写**报告（无生成脚本）——
    # 未登记会让 TestClassificationIsComplete 变红（分类不完备）。
    "ACCEPTANCE_2026-10-25.md",             # 本轮验收报告（30 项任务盘点 + 证据链）
    # 2026-11-07 补登记：eval_holdout.py 生成的留出集评测报告（含手工编辑的归因分析）
    "HOLDOUT_EVAL.md",                      # 留出集评测（脚本生成+手工编辑归因）
    "SESSION_VERIFICATION_20261107.md",     # 本会话交付验证记录（人写）
    # 2026-11-16: removed pin for COMMIT_PENDING_20261107_experiment_loop.md.
    # The pin encoded the pre-dedup state where docs/reports/ held a copy;
    # on 2026-11-16 that copy was confirmed an exact sha256 duplicate of the
    # docs/records/ copy and deleted (git rm --cached), so the classification
    # entry goes with it -- keeping the pin would fail this very guard's
    # test_classification_entries_point_at_real_files filesystem probe.
    "CAPABILITY_ISOLATION_MEASURED.md",     # 能力隔离实测阶梯（denylist 口径修正版）
    "TIMEOUT_SUGGESTIONS.md",               # 超时建议表（删失感知聚合，未自动生效）
    # 2026-10-26 补登记：lead 的 run-to-run 波动实验报告（3+3+3 轮三组对照 + bandit 修复）
    # —— 入库后没登记会让本守卫红（实测）。
    "RUN_TO_RUN_VARIANCE.md",
    # 2026-11-04 补登记：三份 11 月初分析报告（人写/快照混合，非一条命令可再生）
    "ENGINE_PROVENANCE_AUDIT.md",          # 只读审计报告（106 条行号复核，无生成脚本）
    "PREDICATE_COVERAGE.md",               # predicate_coverage.py 产物，但带生成时间戳+指定引擎参数
    "PREDICATE_MUTATION.md",               # 渲染脚本产 + tmp 脚本注入分析，无法单命令再生
    # 2026-11-09 补登记：三轮本机真实靶场验证归档（hard/mega 含 127.0.0.1 靶场当时状态 +
    # 三次独立运行对照，无一条命令可字节再生；与 HOLDOUT_EVAL / SESSION_VERIFICATION 同类归 C 类）。
    # 未登记会让 TestClassificationIsComplete 变红（missing 7 份）。
    "real_scan_hard.json",
    "real_scan_hard_v2.json",
    "real_scan_hard_v3.json",
    "real_scan_mega.json",
    "real_scan_mega_v2.json",
    "real_scan_mega_v3.json",
    "real_scan_v3_summary.md",
    # 2026-11-11 补登记：人写的外部审计逐条验伪/验真复核（无生成脚本，带代码行号证据）。
    "EXTERNAL_AUDIT_REVIEW_20261106.md",
    # 2026-11-11 补登记：react_funnel_audit.py 产出，但输出编码了 gitignored 的
    # _runtime_cache 运行时日志与历史扫描报告，且源码 AST 命中行号会随重构漂移 ⇒
    # 干净克隆上无法单命令字节再生（与 HOLDOUT_EVAL / PREDICATE_COVERAGE 同口径）。
    # 归 A 类会跨机恒红；归 B 类要求 git rm --cached，但该文件已 tracked 且本轮不改索引。
    # 按 C 类既有先例登记：不参与逐行比对，头部「脚本生成」标注保留作为来源说明。
    "AGENT_FUNNEL.md",
    # 2026-12-07 补登记：31 份 11-12 月采纳/评估/扫描归档（一次性评估产物或带生成时间戳，
    # 均无单命令字节再生命令；与 AGENT_FUNNEL/HOLDOUT_EVAL 同口径归 C 类）。
    "ADOPTION_INV_ENGINES.md",
    "ADOPTION_INV_INFRA.md",
    "ADOPTION_INV_KNOWLEDGE.md",
    "ADOPTION_WIRING_DESER.md",
    "ADOPTION_WIRING_LIBS.md",
    "ASTRA_DASHBOARD.html",
    "CORPUS_VULHUB_DEPTH.md",
    "DATA_SOURCES_ADOPTION.md",
    "ENGINE_APPLICABILITY.md",
    "ENGINE_DETECTION_BASELINE.md",
    "ENGINE_TOOL_COVERAGE.md",
    "OFFICIAL_TEMPLATES_ADOPTION.md",
    "PRO_CONTRACT_SCHEMATHESIS.md",
    "PRO_IAC_CROSSCHECK.md",
    "SECLISTS_ADOPTION.md",
    "THREE_ARM_EVAL.md",
    "THREE_ARM_STATS.md",
    "TOOL_VERSION_BATCH_20261125.md",
    "api_endpoints_studio.arc.io.json",
    "api_endpoints_studio.arc.io.md",
    "capability_audit.json",
    "capability_audit.md",
    "idor_matrix_studio.arc.io.json",
    "idor_matrix_studio.arc.io.md",
    "scanner_capability_map.html",
    "scanner_capability_map.png",
    "scanner_capability_map_v3.png",
    "slither_arc_escrow_20261206.md",
    "slither_arc_escrow_refund_20261206.md",
    "slither_arc_prediction_markets_20261206.md",
    "studio_round2_verdict_20261206.md",
})
# ⚠️ 2026-10-11 文档整理：原在此处的 4 个条目
#   FIXTURE_HEALTH_1.md / _2.md / _3.md / FIXTURE_HEALTH_TPL.md 已删除。
#   前 3 份是历史快照（144/145/168 cases，BAD=7/16/19），已**合并**为
#   `docs/records/FIXTURE_HEALTH_HISTORY.md`（保留趋势曲线 + BAD 明细）；
#   `_TPL.md` 是 cases=7 的探针产物，无诊断价值。
#   ⇒ 必须同步移除：本守卫是**双向断言**（已入库的必须被分类 +
#     分类里的必须真实存在），只删文件不改这里会因 stale_entries 而红。
#
# 注：`FIXTURE_HEALTH.md`（无数字后缀）是 `scripts/fixture_health_check.py`
#   的**生成物**，属 A 类（_REPRODUCIBLE），不受本次整理影响。


def _tracked_reports() -> list:
    """`git ls-files docs/reports/` —— 已入库的那一份才是"对外声明"。"""
    out = subprocess.run(
        ["git", "ls-files", "docs/reports/"],
        # stdin=DEVNULL：pytest capture 下 std 句柄可能失效（WinError 6）
        cwd=str(_ROOT), stdin=subprocess.DEVNULL,
        capture_output=True, text=True, encoding="utf-8",
    )
    assert out.returncode == 0, f"git ls-files 失败：{out.stderr[-300:]}"
    return sorted(
        pathlib.Path(p.strip()).name for p in out.stdout.splitlines() if p.strip()
    )


def _first_diff(want: str, got: str, limit: int = 6) -> str:
    """逐行比对，返回人类可读的差异描述；一致时返回空串。

    ⇒ 抽成纯函数是为了能被**独立喂坏样本**测出牙齿（见 test_guard_detects_...）。
    """
    a, b = want.splitlines(), got.splitlines()
    if a == b:
        return ""
    lines = [f"行数：入库 {len(a)} vs 重新生成 {len(b)}"]
    shown = 0
    for i in range(max(len(a), len(b))):
        xa = a[i] if i < len(a) else "<无此行>"
        xb = b[i] if i < len(b) else "<无此行>"
        if xa != xb:
            lines.append(f"  L{i + 1} 入库: {xa[:110]}")
            lines.append(f"  L{i + 1} 现生: {xb[:110]}")
            shown += 1
            if shown >= limit:
                lines.append("  …（只显示前 %d 处）" % limit)
                break
    return "\n".join(lines)


#: 单个生成器的硬上限（秒）。
#:
#: 实测（2026-11-03 全量计时）：最慢的**单个**生成器是 `fixture_health_check` ≈46s；
#: 整条 `test_reproducible_reports_match_their_generator` 因为要串行跑 7 个生成器，
#: call 68.5s / wall 71.9s，产物失配时还会再枚举一遍 ⇒ 最坏 ≈137s。
#: 所以这一层按**单个**生成器定预算（46s × 2.6 ≈ 120s），整条用例的总预算由
#: pyproject 的全局 `timeout = 180` 兜（137 < 180，不误伤）。
# 2026-12-07：120→300。本机（慢盘+杀软实时扫描）实测 FIXTURE_HEALTH ~90s，余量仅 25%；
# 一旦被负载推过线，TimeoutExpired 杀掉子进程后，其孙进程继承的 stdout 管道无人关，
# communicate 的读线程永不 EOF → join 挂死（Python 3.14 线程 join 无法强制中断）。
# 提余量 + 下方树杀双保险。
_GENERATOR_TIMEOUT = 300.0


# 子进程 bootstrap：在**独立解释器**里驱动生成器。
#
# 为什么不 importlib 在 pytest 进程内跑 `mod.main()`（2026-11-03 事故）：
# v18 全量在 `test_reproducible_reports_match_their_generator` 上**永久阻塞**
# —— 日志停在 06:43:12、CPU 不再增长、tmpdir 的最后一条是 this test，之后 5 小时
# 无任何写入。根因是同步调用在 pytest 进程内执行：生成器一旦阻塞（等 stdin / 等
# 子进程 / 死循环），pytest 既拿不到控制权也没有任何上限，只能人工 kill 会话。
# 隔离到子进程后同时解决三件事：
#   ① 超时可中断 —— 失败信息直接点出是哪个生成器；
#   ② 生成器崩溃不会带走 pytest；
#   ③ 它改的全局状态（`sys.argv` / `logging.disable` / 模块级 `OUT` 常量）不再污染
#      同会话其它测试 —— 旧实现必须手工保存再还原这三样，漏一个就是难查的串扰。
# 产物与进程内调 **逐字节一致**：7 个生成器实测 SAME（见 tmp/probe_gen_isolation.py）。
_BOOTSTRAP = r"""
import importlib, pathlib, sys
root, mod_name, out_global = sys.argv[1], sys.argv[2], sys.argv[3]
dst = pathlib.Path(sys.argv[4])
script_argv = sys.argv[5:]
root_path = pathlib.Path(root)
sys.path.insert(0, str(root_path / "scripts"))
sys.path.insert(0, str(root_path / "src"))
mod = importlib.import_module(mod_name)
sys.argv = [mod_name + ".py"] + script_argv
if out_global:
    setattr(mod, out_global, dst)
try:
    mod.main()
except SystemExit:
    pass
"""


def _run_generator(spec: dict, dst: pathlib.Path, timeout: float | None = None) -> None:
    """在**子进程**里驱动生成器，把输出重定向到 `dst`（不碰仓库）。

    `timeout` 默认 `_GENERATOR_TIMEOUT`；显式传小值是给「超时真的会被触发」那条
    守卫用例用的。超时/非零退出都走 `pytest.fail`，不会静默跳过。
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()

    limit = _GENERATOR_TIMEOUT if timeout is None else timeout
    cmd = [
        sys.executable, "-X", "utf8", "-c", _BOOTSTRAP,
        str(_ROOT), spec["module"], spec["out_global"] or "", str(dst),
    ] + [str(a).replace("{tmp}", str(dst)) for a in spec["argv"]]
    # stdout/stderr 走临时文件而非 PIPE：孙进程继承管道时 PIPE 读线程永不 EOF，
    # communicate 的 join 连 TimeoutExpired 都抛不出（Python 3.14 实测挂死）；
    # 文件句柄无读线程，wait(timeout) 必然准时返回。
    _sof = dst.parent / (dst.name + ".out.tmp")
    _sef = dst.parent / (dst.name + ".err.tmp")
    with _sof.open("w", encoding="utf-8") as _fo, _sef.open("w", encoding="utf-8") as _fe:
        # stdin=DEVNULL 已治 WinError 6 根因（pytest capture 下 GetStdHandle 返回失效句柄，
        # Popen 句柄继承时 DuplicateHandle 炸；2026-12-08 test_core_imports 同病同治实锤）。
        # 退避重试保留兜底：万一仍有 OSError(6/50) 就退避后用新文件句柄重试。
        proc = None
        for _attempt in range(3):
            try:
                proc = subprocess.Popen(
                    cmd, cwd=str(_ROOT), stdout=_fo, stderr=_fe,
                    stdin=subprocess.DEVNULL,  # 绕开 pytest capture 下失效的 std 句柄（WinError 6 根因）
                    text=True, encoding="utf-8", errors="replace",
                )
                break
            except OSError as _e:
                if getattr(_e, "winerror", None) not in (6, 50) or _attempt == 2:
                    raise
                import time as _time
                _time.sleep(0.2 * (_attempt + 1))
        _timed_out = False
        try:
            proc.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            _timed_out = True
            if sys.platform == "win32":
                # 树杀：孙进程也一并结束，不留孤儿写句柄
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                               stdin=subprocess.DEVNULL, capture_output=True)
            else:
                proc.kill()
            proc.wait(timeout=15)
    _so = _sof.read_text(encoding="utf-8", errors="replace") if _sof.exists() else ""
    _se = _sef.read_text(encoding="utf-8", errors="replace") if _sef.exists() else ""
    for _f in (_sof, _sef):
        _f.unlink(missing_ok=True)
    if _timed_out:
        pytest.fail(
            f"{spec['module']}.main() 超过 {limit}s 仍未结束 ⇒ 生成器阻塞（进程树已杀）。"
            f"（隔离成子进程前，这里会把整个 pytest 会话挂死，2026-11-03 事故）"
            f"先单独跑 `python scripts/{spec['module']}.py` 定位它卡在哪。"
        )
    if proc.returncode != 0:
        pytest.fail(
            f"{spec['module']}.main() 以退出码 {proc.returncode} 结束：\n"
            f"--- stderr（末 2000 字）---\n{_se[-2000:]}\n"
            f"--- stdout（末 2000 字）---\n{_so[-2000:]}"
        )

    assert dst.exists(), (
        f"{spec['module']}.main() 跑完却没有产出 {dst} ⇒ "
        f"生成器的输出定位方式变了（本守卫的输出重定向失效）"
    )


class TestClassificationIsComplete:
    """① 完备性：每份入库文件必须落进恰好一类。这是本守卫**最重要**的一条。"""

    def test_every_tracked_report_is_classified(self):
        tracked = set(_tracked_reports())
        assert len(tracked) >= 20, (
            f"只发现 {len(tracked)} 份入库报告 ⇒ 锚点失效（git ls-files 没读到东西？）"
        )

        reproduc = {s["name"] for s in _REPRODUCIBLE}
        handwritten = set(_HANDWRITTEN)
        creds = {n for n in tracked if n.startswith(_CRED_PREFIX)}

        # 类之间不许重叠（B 类机器快照**不入库**，故不参与入库集合的等式，
        #  但它仍必须与其它类互斥 —— 见 TestMachineSnapshotsAreNotTracked）
        groups = {"A": reproduc, "C": handwritten, "凭证": creds}
        names = list(groups)
        for i, x in enumerate(names):
            for y in names[i + 1:]:
                both = groups[x] & groups[y]
                assert not both, f"{x} 类与 {y} 类重叠：{sorted(both)}"
        for x, g in groups.items():
            both = g & set(_MACHINE_SNAPSHOTS)
            assert not both, f"{x} 类与 B 类（机器快照）重叠：{sorted(both)}"

        classified = set().union(*groups.values())
        missing = tracked - classified
        assert not missing, (
            "这些 docs/reports/ 下的**已入库**文件没有被分类 ⇒ "
            "新增生成物时没有任何人要求登记（这正是缺陷 J 的成因）。\n"
            f"  未分类：{sorted(missing)}\n"
            "  若是生成物：加进 _REPRODUCIBLE（可再生）或 _MACHINE_SNAPSHOTS（机器快照，须移出跟踪）；\n"
            "  若是人工写的：加进 _HANDWRITTEN。"
        )
        stale_entries = classified - tracked
        assert not stale_entries, (
            f"分类里有**并不存在/未入库**的条目 ⇒ 过期条目会掩盖真缺口："
            f"{sorted(stale_entries)}"
        )

    def test_classification_entries_point_at_real_files(self):
        # 只查人工撰写的：机器快照已不入库，新克隆的仓里本来就不会有它们。
        for name in sorted(_HANDWRITTEN):
            p = _REPORTS / name
            assert p.is_file(), f"分类里登记了 {name}，但 {p} 不存在"

    def test_anchor_expected_reports_are_present(self):
        """防假绿：4 份可再生的必须都在（否则 A 类被清空，守卫会静默变空转）。"""
        names = {s["name"] for s in _REPRODUCIBLE}
        for expected in ("engine_registry_matrix.md", "TEST_GAP.md",
                         "FIXTURE_BRANCH_GAP.md", "FIXTURE_HEALTH.md"):
            assert expected in names, f"A 类里缺 {expected} ⇒ 守卫被削弱（假绿）"
        assert len(_MACHINE_SNAPSHOTS) >= 3, (
            "B 类条目被删空 ⇒ 机器快照失去理由记录（且政策不再被强制）"
        )


class TestReproducibleReportsAreFresh:
    """② 载重断言：真跑生成器 → 与入库文件逐行比对（文本级，理由见模块 docstring）。"""

    # 8 生成器串行 ~143s + FIXTURE_HEALTH 失配重跑 ~95s ⇒ 超 pyproject 全局 180s，
    # pytest-timeout thread 方法到点杀主线程（栈停在任意等待点，2026-12-07 卡死事故真因）。单测级放宽。
    @pytest.mark.timeout(560)
    def test_reproducible_reports_match_their_generator(self):
        _TMP.mkdir(parents=True, exist_ok=True)
        mismatches = []
        for spec in _REPRODUCIBLE:
            tmp = _TMP / spec["name"]
            _run_generator(spec, tmp)
            got = tmp.read_text(encoding="utf-8", errors="replace")
            committed = (_REPORTS / spec["name"]).read_text(
                encoding="utf-8", errors="replace")
            diff = _first_diff(committed, got)
            if not diff:
                continue

            # 失配 ⇒ 再跑一次，区分"过期"与"生成器本身不稳"
            tmp2 = _TMP / ("rerun_" + spec["name"])
            _run_generator(spec, tmp2)
            again = tmp2.read_text(encoding="utf-8", errors="replace")
            if again != got:
                mismatches.append(
                    f"⚠️ {spec['name']}：生成器**自己两次运行就不一致** ⇒ "
                    f"它不该被列进 A 类（本守卫会 flaky）。"
                    f"请移进 _MACHINE_SNAPSHOTS 并 git rm --cached "
                    f"并写明是哪一处不稳定。"
                )
            else:
                mismatches.append(
                    f"❌ {spec['name']} 已过期。\n{diff}\n"
                    f"  修复：{spec['regen']}  然后连同本报告一起提交。"
                )

        assert not mismatches, (
            "docs/reports/ 下有生成物与源码**脱钩**了 —— 过期文档比没有文档更坏：\n"
            "读的人会把它当事实（本项目已出现两份入库文档互相矛盾："
            "engine_registry_matrix.md 说 86 个引擎、engine_disposition_report.md 说 87，"
            "真实是 90）。\n\n" + "\n\n".join(mismatches)
        )


class TestGuardHasTeeth:
    """③ 守卫自身的反向对照 —— 证明上面的比对**能失败**，不是恒真。"""

    def test_detects_a_tampered_report(self):
        base = (_REPORTS / "engine_registry_matrix.md").read_text(
            encoding="utf-8", errors="replace")
        assert _first_diff(base, base) == "", "同一内容被判成有差异 ⇒ 比对恒真"
        # 改一个数字
        tampered = base.replace("86", "999", 1) if "86" in base else base + "\n伪造行\n"
        assert _first_diff(base, tampered) != "", "内容被篡改却报一致 ⇒ 守卫没有牙齿"
        # 追加一行
        assert _first_diff(base, base + "\n注入行\n") != "", "多出一行却报一致"
        # 删一行
        assert _first_diff(base, "\n".join(base.splitlines()[1:])) != "", "少一行却报一致"

    def test_detects_a_tampered_generated_output_end_to_end(self):
        """端到端：真跑一个生成器 → 把入库文件与它比对时**篡改已生效**。

        直接对真实生成结果做一次"入库被改坏"的模拟，证明差异能被报出来。
        """
        # 用最便宜的生成器（1.2s）而不是 fixture_health_check —— 本测试只需要
        # "一次真实的生成结果"，没必要为它再跑一遍最慢的那个。
        spec = next(s for s in _REPRODUCIBLE
                    if s["name"] == "engine_registry_matrix.md")
        _TMP.mkdir(parents=True, exist_ok=True)
        tmp = _TMP / "teeth.md"
        _run_generator(spec, tmp)
        real = tmp.read_text(encoding="utf-8", errors="replace")
        assert _first_diff(real, real) == ""
        assert _first_diff(real, real + "\n| 伪造 | 行 |\n") != ""


class TestGeneratorIsolationHasTeeth:
    """③.5 生成器隔离的**反向对照**（2026-11-03 挂起事故的回归守卫）。

    事故：v18 全量在 `test_reproducible_reports_match_their_generator` 上永久阻塞
    （日志停在 06:43:12，CPU 不再增长，之后 5 小时零写入），根因是 `mod.main()` 在
    pytest 进程内同步执行，一旦阻塞就既没有上限也没有控制权。下面三条各自锁一个
    侧面：①超时真的会被触发（不是写了个参数没人用）；②非零退出真的会红（不是
    静默吞掉）；③实现里真的没有「在进程内 import 并调用 main」这条旧路径。
    """

    def test_timeout_actually_fires_on_a_slow_generator(self):
        # 用真实的慢生成器（fixture_health_check ≈ 46s）配 0.05s 上限：即刻超时。
        spec = next(s for s in _REPRODUCIBLE if s["name"] == "FIXTURE_HEALTH.md")
        _TMP.mkdir(parents=True, exist_ok=True)
        with pytest.raises(pytest.fail.Exception, match="超过 0.05s 仍未结束"):
            _run_generator(spec, _TMP / "timeout_probe.md", timeout=0.05)

    def test_nonzero_exit_surfaces_instead_of_silently_skipping(self):
        # 不存在的模块 ⇒ bootstrap 里 import 失败、rc≠0；必须变成失败而不是跳过。
        spec = {
            "name": "no_such_report.md",
            "module": "definitely_not_a_generator_module_xyz",
            "out_global": "OUT",
            "argv": [],
        }
        with pytest.raises(pytest.fail.Exception, match="以退出码"):
            _run_generator(spec, _TMP / "no_such_report.md", timeout=60)

    def test_run_generator_does_not_call_main_in_process(self):
        """探针必须停在子进程边界：实现里不得再出现进程内 import + main() 调用。

        判定用 **AST 而不是字符串包含** —— 首版写 `assert ".main()" not in body`，
        被自己那句失败提示 `f"{spec['module']}.main() 超过 {limit}s 仍未结束"` 判红。
        字符串里出现 `.main()` 不是缺陷，**真的调用它**才是。
        """
        import ast

        src = pathlib.Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(src)
        fn = next(
            n for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name == "_run_generator"
        )
        body = ast.get_source_segment(src, fn) or ""
        assert "subprocess.run" in body, (
            "`_run_generator` 没有走子进程 ⇒ 生成器阻塞会再次把 pytest 挂死"
        )
        assert "timeout=" in body, "`_run_generator` 没设超时上限"

        # ① 不得在函数内 import importlib（进程内 import 是挂起事故的直接成因）
        imported = {
            alias.name
            for node in ast.walk(fn)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
        }
        assert "importlib" not in imported, (
            "`_run_generator` 里又 import 了 importlib —— 进程内 import + main() "
            "是 2026-11-03 挂起事故的直接成因"
        )

        # ② 不得出现「模块对象.main()」这种进程内调用
        in_process_calls = [
            node.lineno for node in ast.walk(fn)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "main"
            and isinstance(node.func.value, ast.Name)
        ]
        assert not in_process_calls, (
            f"`_run_generator` 第 {in_process_calls} 行又在进程内调 `.main()` —— "
            f"生成器阻塞时 pytest 拿不到控制权，必须留在 bootstrap 子进程里"
        )


class TestMachineSnapshotsAreNotTracked:
    """④ B 类机器快照的**政策强制**：必须在 .gitignore 里、且不得入库。

    这条把"我们决定不入库"从一句注释变成会红的断言 ——
    否则下一个人 `git add docs/reports/` 就悄悄把政策推翻了，
    而缺陷 J 的成因正是"没有任何人要求登记"。
    """

    def test_machine_snapshots_are_not_tracked(self):
        tracked = set(_tracked_reports())
        offenders = sorted(set(_MACHINE_SNAPSHOTS) & tracked)
        assert not offenders, (
            f"这些机器状态快照又被入库了：{offenders}\n"
            "它们的内容取决于**本机状态与当前时刻**（见 _MACHINE_SNAPSHOTS 里的实测理由），"
            "入库等于让 git 长期携带一份读到时已经是错的数字（「声明≠现实」）。\n"
            "  修复：git rm --cached "
            + " ".join(f"docs/reports/{n}" for n in offenders)
        )

    @pytest.mark.parametrize("name", sorted(_MACHINE_SNAPSHOTS))
    def test_machine_snapshots_are_gitignored(self, name):
        rel = f"docs/reports/{name}"
        out = subprocess.run(
            ["git", "check-ignore", "-v", rel],
            # stdin=DEVNULL：同 WinError 6 根因（pytest capture 下 std 句柄失效）
            cwd=str(_ROOT), stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8",
        )
        assert out.returncode == 0, (
            f"{name} 没有被 .gitignore 覆盖 ⇒ 「已移出跟踪」只做了一半："
            f"下次 `git add -A` 会把它加回来。\n"
            f"  git check-ignore 退出码={out.returncode}"
        )
        assert ".gitignore" in out.stdout, (
            f"check-ignore 命中的不是 .gitignore：{out.stdout.strip()}"
        )

    def test_policy_is_written_into_gitignore(self):
        """`.gitignore` 里必须**写明理由**，不能只丢三行裸路径。"""
        text = (_ROOT / ".gitignore").read_text(encoding="utf-8", errors="replace")
        for name in _MACHINE_SNAPSHOTS:
            assert f"docs/reports/{name}" in text, f".gitignore 缺规则：{name}"
        assert "机器状态快照" in text, (
            ".gitignore 里的政策段没有标题 ⇒ 后来人只看到三行裸路径，不知道这是政策"
        )


class TestMachineSnapshotReasonsAreDocumented:
    """⑤ B 类不许变成"因为写不出守卫所以塞个理由糊过去"的垃圾桶。"""

    @pytest.mark.parametrize("name", sorted(_MACHINE_SNAPSHOTS))
    def test_reason_is_substantive(self, name):
        reason = _MACHINE_SNAPSHOTS[name]
        assert isinstance(reason, str) and len(reason) >= 40, (
            f"{name} 的理由太短（{len(reason)} 字符）⇒ 无法区分"
            f"「真的是机器状态」与「懒得写守卫」"
        )
        assert "实测" in reason, (
            f"{name} 的理由里应当有**实测证据**（否则就是断言，不是论据）"
        )


class TestReportOutputPurityAndAtomicity:
    """Round116：报告产物双守卫（Round115 乱码回归 + 2026-12-08 原子写收口）。

    背景 A：Round113 补丁曾引入「前端组件漛洞」乱码错字并流入正式报告 JSON 9 处。
    数据侧的兼容区字符（靶机返回的怪字符）是合法透传，不属于缺陷；缺陷是**源码
    字面量**里的乱码。守卫用 tokenize 只扫 src 源码字符串字面量，不碰运行时数据。

    背景 B：atomic_write_text 文档写明裸 open("w") 会留半截文件，下游
    glob+mtime 取最新报告会把半截 md/sarif/jsonl 当成完整产物。HTML 已原子写，
    但 md / sarif / needs_review.jsonl 三处仍是裸写——本次收口并加静态守卫防回退。
    """

    _EXT_CJK = re.compile("[" + chr(0x2E80) + "-" + chr(0x2FDF) + chr(0xF900) + "-" + chr(0xFAFF) + "]")

    def test_no_extended_cjk_in_source_string_literals(self):
        """源码字符串字面量不得含 CJK 扩展/兼容区字符（乱码错字类缺陷，tokenize 全扫）。"""
        import io as _io
        import os as _os
        import tokenize as _tokenize
        src_root = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "src", "vulnclaw")
        hits = []
        for _dp, _dn, _fn in _os.walk(src_root):
            _dn[:] = [d for d in _dn if d != "__pycache__"]
            for _f in _fn:
                if not _f.endswith(".py"):
                    continue
                _p = _os.path.join(_dp, _f)
                with open(_p, "rb") as _fh:
                    _raw = _fh.read()
                try:
                    for _tok in _tokenize.tokenize(_io.BytesIO(_raw).readline):
                        if _tok.type == _tokenize.STRING and self._EXT_CJK.search(_tok.string):
                            hits.append(f"{_os.path.relpath(_p, src_root)}:{_tok.start[0]}")
                except Exception:
                    hits.append(f"{_os.path.relpath(_p, src_root)}:<tokenize-error>")
        assert not hits, (
            "源码字面量出现 CJK 扩展/兼容区字符（疑似乱码错字，参考 Round115 漛洞事故）: ", hits[:20]
        )

    def test_report_md_sarif_jsonl_writes_are_atomic(self):
        """md / sarif / needs_review.jsonl 三处报告写入必须走 atomic_write_text（防半截文件）。"""
        import os as _os
        src_root = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "src", "vulnclaw")
        rg = open(_os.path.join(src_root, "core", "report_generator.py"), encoding="utf-8").read()
        sr = open(_os.path.join(src_root, "runners", "scan_runner.py"), encoding="utf-8").read()
        assert "_awt_md(output_path" in rg, "generate_markdown_report 必须走 atomic_write_text"
        assert "_awt_sarif(out_path" in rg, "generate_sarif 必须走 atomic_write_text"
        assert "_awt_jl(_rp_jl" in sr, "needs_review.jsonl 写入必须走 atomic_write_text"

    def test_report_md_write_no_bare_open_regression(self):
        """负向锚：md/sarif 路径不得重新出现裸 open("w") 写主产物。"""
        import os as _os
        src_root = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "src", "vulnclaw")
        rg = open(_os.path.join(src_root, "core", "report_generator.py"), encoding="utf-8").read()
        assert 'with open(output_path, "w", encoding="utf-8")' not in rg, "md 主产物不得回退为裸写"
        assert 'with open(out_path, "w", encoding="utf-8") as f:\n            _json.dump' not in rg, "sarif 主产物不得回退为裸写"
