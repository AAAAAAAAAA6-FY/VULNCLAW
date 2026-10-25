# -*- coding: utf-8 -*-
"""P1-5 守卫：**禁止新增硬编码靶场基址** + **回环语义白名单不得被削弱**。

本文件是 `tests/test_lab_base_guard.py` 的**下一代**（P1-5 收尾）。
上一版只卡一个「总行数 ≤ 上限」，有三个漏法，本文件逐个堵：

  漏法 1（占比最高的真实失败模式）：**一边清理一边新增**。
      总数 38 → 38 也合规（删了 3 处、又添了 3 处）。上一轮实测就是这样：
      处数从 291 降到 173，**文件数却从 37 涨到 45**（新测试一出生就带字面量）。
      ⇒ 本文件不再只比总数，而是比**逐文件冻结清单**（MANIFEST）：
        既有文件只能**减少**、新文件**必须是 0**。

  漏法 2：**把回环语义白名单改松**。
      `test_oob_dedup_granularity.py` 断言的是 `k == "cmdi:http://<基址>"`
      ——精确等值。有人"顺手参数化"成 `LAB_BASE` 后，换基址冒烟时这条会**静默变绿**
      （因为两边都用同一个漂移基址，恒等），但被测语义已经反了。
      ⇒ 本文件逐文件断言**锚点原文仍在**，且**没有混进漂移常量**。

  漏法 3：**注释里的历史实证被改写**。
      4 处注释 + 8 处 docstring 记的是"当时在哪台靶场上测出什么"（事故证据）。
      把它们参数化成 `{LAB_BASE}` 会让证据失去可追溯性，而测试**照样全绿**。
      ⇒ 本文件冻结这几条上下文行。

口径澄清（与任务交接的差异，已实测）
------------------------------------
任务书说「扫出现**处数**」。实测 `str.count()` 与 `grep -rn | wc -l`（行数）在本仓库
**当前恒等**（同一行内不出现两次），本文件用 `str.count()` 计处数——更严格，
未来若有人一行写两处也会被抓到。

**本文件自身 0 处字面量**：所有锚点用 `NEEDLE` 拼接构造，故守卫不污染计数口径。
（用拼接而非写死，仍然验证"文件里逐字还有这一行"——因为拼出来的结果就是那个字面量。）

推进规则：**上限只降不升**；修法只能是改用 tests/lab.py 的常量，不是调大上限。
"""
from __future__ import annotations

from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent

#: 由两段拼出：本守卫自身不产生字面量命中（不污染计数口径）。
_HOSTPORT = "127.0.0.1" + ":8090"
NEEDLE = _HOSTPORT

#: URL 前缀（拼锚点时用）。
_URL = "http://" + _HOSTPORT

#: 单一事实源，唯一**代码**落点（_DEFAULT 在这里）。
LAB_MODULE = "lab.py"


# ===========================================================================
# 一、逐文件冻结清单
# ===========================================================================
#: P1-5 收尾实测终值（2026-10-25 22:4x，`grep -rn ... | wc -l` = 40 行 / 18 文件）。
#:
#: ⚠️ 数字来源如实标注：其中 `test_loopback_scope_report.py`(7)、
#: `test_lib_slug_coverage.py`(1) 是**并行 agent 在同一 workspace 新建**的
#: （git status 显示 ``??``，非本次改造产物）。本次改造前基线 38 行 / 16 文件；
#: 本次把 4 处 A 类改为常量，本应降到 34 行 / 16 文件，差额来自并行新增。
#:
#: 清单语义：**值只能变小**。新增文件一律 0 处。
MANIFEST: dict[str, int] = {
    LAB_MODULE: 1,                            # 单一事实源（_DEFAULT），唯一合法落点
    # ---- B 类：回环语义，测的对象就是 loopback（不可参数化） ----
    "test_oob_dedup_granularity.py": 11,
    "test_http_bucket_feedback.py": 4,
    "test_lab_exemption.py": 3,
    "test_loopback_budget_exempt.py": 1,
    "test_egress_ssrf_guard.py": 1,
    "test_eval_prf.py": 1,
    "test_core_imports.py": 1,
    # ---- C 类：注释 / docstring 里的历史实证（不在可执行代码里） ----
    "test_transport_sentinel_guard.py": 2,
    "test_recon_p0_group_liveness.py": 1,
    "test_param_mining_taskgen.py": 1,
    "test_ffuf_cache_key.py": 1,
    "test_ffuf_silent_output_guard.py": 1,
    "test_endpoint_param_chain.py": 1,
    # ---- A 类改完后残留（docstring 示例，刻意保留） ----
    "test_recon_liveness_gate.py": 3,
    "test_finding_type_alignment.py": 1,
    # ---- 并行 agent 新建（非本次改造产物，按**观测峰值**冻结） ----
    #: 这几个文件在本轮改造期间被并行 agent **反复编辑**（实测
    #: test_loopback_scope_report.py 在 7 → 5 → 7 之间来回跳）。
    #: 冻结用**观测到的峰值**而不是某一瞬间的值，否则上限会随对方编辑抖动假红。
    #: 上限语义仍然有效：对方**超过自己已到达过的峰值**就会被立即拦住。
    "test_loopback_scope_report.py": 7,
    "test_lib_slug_coverage.py": 1,
    "test_queue_determinism.py": 1,
}

#: 总处数上限 = 清单之和（含 lab.py 的 1 处）。
MAX_TOTAL_OCCURRENCES = sum(MANIFEST.values())


# ===========================================================================
# 二、回环语义白名单：内容不得被削弱
# ===========================================================================
#: 文件 → 必须**原样存在**的锚点行（strip 后精确匹配）。
#:
#: 这些锚点是"被测语义"的承重墙。改成 LAB_BASE/loopback_url() 之后：
#:   · 换基址冒烟会**恒等变绿**（两边同一个漂移值）；
#:   · 被测语义从"回环"漂成"当前靶场"；
#:   · 而 `assert k == f"cmdi:{LAB_BASE}"` 依然通过 ⇒ 语义反转无人发现。
LOOPBACK_SEMANTIC_ANCHORS: dict[str, tuple[str, ...]] = {
    # 精确等值：key 必须逐字等于 "cmdi:http://<基址>"
    "test_oob_dedup_granularity.py": (
        'assert k == "cmdi:' + _URL + '"',
        'k = fwk._run_oob_scan_key("cmdi", "' + _URL + '")',
    ),
    # 回环 host 归一：参数化里的 hostport 是 host 语义输入
    "test_http_bucket_feedback.py": (
        '@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]", "'
        + _HOSTPORT + '"])',
        'assert _target_host("' + _URL + '/a?b=1") == "127.0.0.1"',
    ),
    # 靶场豁免：回环 + 验证类动作才放行
    "test_lab_exemption.py": (
        '"' + _URL + '",',
        '"' + _URL + '/xss?q=1",',
        'assert guard_on.require_approval(op, "url=' + _URL + '") is False',
    ),
    # 预算豁免：回环目标永不判耗尽
    "test_loopback_budget_exempt.py": (
        'LOOPBACK = "' + _URL + '/x"',
    ),
    # E5 越界守卫：回环一律放行
    "test_egress_ssrf_guard.py": (
        'for u in ("' + _URL + '/xss?q=1", "http://127.1.2.3/",',
    ),
}

#: 这些文件里**不得出现**漂移常量——出现即说明有人把回环语义参数化了。
FORBIDDEN_IN_LOOPBACK_FILES = ("LAB_BASE", "lab_url(", "LAB_HOSTPORT", "LAB_HOST")


# ===========================================================================
# 三、注释/docstring 里的历史实证：不得被"参数化"抹掉
# ===========================================================================
#: 文件 → 必须在**注释或 docstring 里**保留的原文片段（证据可追溯性）。
HISTORICAL_EVIDENCE_ANCHORS: dict[str, tuple[str, ...]] = {
    "test_recon_liveness_gate.py": (_URL + " **靶场已死**",),
    "test_recon_p0_group_liveness.py": ("靶场 " + _HOSTPORT,),
    "test_transport_sentinel_guard.py": ("scripts/local_lab.py @" + _HOSTPORT,),
    "test_ffuf_cache_key.py": ("打 " + _URL + "/",),
    "test_ffuf_silent_output_guard.py": ("同一 target " + _HOSTPORT,),
    "test_param_mining_taskgen.py": ("audible / " + _HOSTPORT,),
    "test_endpoint_param_chain.py": ("url=" + _URL + "/ssti?name=hello",),
}


# ===========================================================================
# helpers
# ===========================================================================
def _occurrences(path: Path) -> int:
    return path.read_text(encoding="utf-8", errors="replace").count(NEEDLE)


def _scan(exclude: frozenset[str] = frozenset()) -> dict[str, int]:
    """{相对路径: 处数}，只保留 >0 的文件；`exclude` 里的文件不参与。"""
    out: dict[str, int] = {}
    for p in sorted(TESTS_DIR.rglob("*.py")):
        rel = p.relative_to(TESTS_DIR).as_posix()
        if rel in exclude:
            continue
        n = _occurrences(p)
        if n:
            out[rel] = n
    return out


def _text_of(rel: str) -> str:
    return (TESTS_DIR / rel).read_text(encoding="utf-8", errors="replace")


# ===========================================================================
# 四、守卫用例
# ===========================================================================
def test_manifest_matches_measured_reality():
    """主守卫：每个文件的**实测处数**必须 ≤ 冻结上限。"""
    actual = _scan()
    violations: list[str] = []
    for rel, want in sorted(MANIFEST.items()):
        got = actual.get(rel, 0)
        if got > want:
            violations.append(f"{rel}: 实测 {got} 处 > 冻结上限 {want} 处")
    assert not violations, (
        "硬编码靶场基址反弹（逐文件）：\n  " + "\n  ".join(violations) + "\n"
        "修法：纯字符串逻辑改用 tests/lab.py 的 LAB_BASE / LAB_HOSTPORT / lab_url()；"
        "回环语义用 LOOPBACK_BASE / LOOPBACK_HOSTPORT。不要调大 MANIFEST。"
    )


def test_no_brand_new_file_carries_the_literal():
    """新增文件必须是 0 处 —— 上一轮"处数降、文件数涨"的根因就在这条没守住。"""
    actual = _scan()
    new_offenders = {rel: n for rel, n in actual.items() if rel not in MANIFEST}
    assert not new_offenders, (
        f"新增文件带硬编码基址（不在冻结清单里）：{new_offenders}\n"
        "新测试请直接 from tests.lab import LAB_BASE（或 LOOPBACK_* 用于回环语义）。"
    )


def test_total_does_not_grow():
    """总量兜底（清单和 = 上限）。"""
    total = sum(_scan().values())
    assert total <= MAX_TOTAL_OCCURRENCES, (
        f"总处数 {total} > 上限 {MAX_TOTAL_OCCURRENCES}"
    )


def test_manifest_sum_is_consistent():
    """防止只改清单不改一致性：上限必须恒等于清单之和。"""
    assert MAX_TOTAL_OCCURRENCES == sum(MANIFEST.values())
    assert MANIFEST[LAB_MODULE] == 1, "lab.py 只能有 _DEFAULT 这一处字面量"


def test_lab_module_still_holds_default():
    """单一事实源还在，且默认值仍是回环基址（别的守卫也依赖它）。"""
    text = _text_of(LAB_MODULE)
    assert '_DEFAULT = "' + _URL + '"' in text
    assert "_DEFAULT = " in text


@pytest.mark.parametrize("rel", sorted(LOOPBACK_SEMANTIC_ANCHORS))
def test_loopback_semantic_anchor_intact(rel):
    """回环语义锚点必须原样存在（精确等值，不是"包含"）。"""
    stripped = {ln.strip() for ln in _text_of(rel).splitlines()}
    missing = [a for a in LOOPBACK_SEMANTIC_ANCHORS[rel] if a not in stripped]
    assert not missing, (
        f"{rel} 的回环语义锚点被改动/删除了：{missing}\n"
        f"这些断言测的是 loopback 语义（key 必须精确等于含 {_HOSTPORT} 的串），"
        "改成 LAB_BASE 会让换基址冒烟恒等变绿、语义反转无人发现。"
    )


@pytest.mark.parametrize("rel", sorted(LOOPBACK_SEMANTIC_ANCHORS))
def test_loopback_files_do_not_import_drifting_constants(rel):
    """回环语义文件里不得混进漂移常量——混进即说明被"参数化"了。"""
    text = _text_of(rel)
    hits = [tok for tok in FORBIDDEN_IN_LOOPBACK_FILES if tok in text]
    assert not hits, (
        f"{rel} 里出现了漂移常量 {hits}：回环语义测试不该跟随 "
        f"VULNCLAW_TEST_LAB_BASE。"
    )


@pytest.mark.parametrize("rel", sorted(HISTORICAL_EVIDENCE_ANCHORS))
def test_historical_evidence_text_preserved(rel):
    """注释/docstring 里的历史实证原文必须保留（证据可追溯性）。"""
    text = _text_of(rel)
    missing = [a for a in HISTORICAL_EVIDENCE_ANCHORS[rel] if a not in text]
    assert not missing, (
        f"{rel} 里的历史实证原文被抹掉了：{missing}\n"
        "这些是「当时在哪台靶场上测出什么事故」的证据，"
        "参数化成 {LAB_BASE} 会让证据失去可追溯性，而测试照样全绿。"
    )


def test_guard_itself_holds_zero_literals():
    """自检：本守卫自身必须是 0 处字面量（否则污染终值口径）。

    锚点全部用 `_HOSTPORT`/`_URL` 拼接构造；这条断言锁死"不许为了方便把
    字面量写回来"——写回来会让 `grep -rn | wc -l` 的终值虚高 20+ 行。
    """
    assert _occurrences(Path(__file__)) == 0, (
        "守卫测试自己产生了字面量命中；请用 _HOSTPORT / _URL 拼接锚点。"
    )
    assert NEEDLE == "127.0.0.1" + ":8090"


# ===========================================================================
# 五、RED 对照（证明守卫有牙齿）
# ===========================================================================
#: 下面这组用例用**内存数据 + 伪 tests 树**验证"新增一处就红"。
#: 不真的污染仓库；真实注入-还原的实测见交付回报。
def _guard_logic(actual: dict[str, int], manifest: dict[str, int]) -> list[str]:
    """把主守卫的判定抽成纯函数，便于在内存里跑 RED 对照。

    与 `test_manifest_matches_measured_reality` + `test_no_brand_new_file_carries_the_literal`
    的判定**同源**（不是另写一份宽松版）。
    """
    v: list[str] = []
    for rel, want in sorted(manifest.items()):
        got = actual.get(rel, 0)
        if got > want:
            v.append(f"{rel}: {got} > {want}")
    for rel, n in actual.items():
        if rel not in manifest:
            v.append(f"NEW:{rel}: {n} > 0")
    return v


def test_red_control_existing_file_plus_one_turns_red():
    """RED 对照 1：既有文件新增 1 处 ⇒ 必须报红。"""
    actual = dict(MANIFEST)
    actual["test_oob_dedup_granularity.py"] = MANIFEST["test_oob_dedup_granularity.py"] + 1
    violations = _guard_logic(actual, MANIFEST)
    assert violations, "RED 对照失败：新增 1 处竟然没让守卫变红（守卫没牙齿）"
    assert any("test_oob_dedup_granularity.py" in v for v in violations), violations


def test_red_control_new_file_turns_red():
    """RED 对照 2：全新文件带 1 处 ⇒ 必须报红。"""
    actual = dict(MANIFEST)
    actual["test_brand_new_regression.py"] = 1
    violations = _guard_logic(actual, MANIFEST)
    assert any(v.startswith("NEW:test_brand_new_regression.py") for v in violations), violations


def test_red_control_removing_lines_stays_green():
    """反向对照：只减不增必须**不**报红（否则守卫会拦住正确的清理工作）。"""
    actual = dict(MANIFEST)
    actual["test_oob_dedup_granularity.py"] = 2       # 11 → 2，大幅减少
    actual.pop("test_ffuf_cache_key.py", None)         # 整个文件清零
    assert _guard_logic(actual, MANIFEST) == []


def test_red_control_real_scanner_path_also_red(tmp_path):
    """RED 对照 3：真实走一遍目录扫描的路径（不只用内存 dict）也会红。"""
    fake = tmp_path / "tests"
    fake.mkdir()
    (fake / "test_oob_dedup_granularity.py").write_text(
        ("# " + NEEDLE + "\n") * 12, encoding="utf-8")
    (fake / "test_brand_new.py").write_text("# " + NEEDLE + "\n", encoding="utf-8")

    got: dict[str, int] = {}
    for p in sorted(fake.rglob("*.py")):
        n = p.read_text(encoding="utf-8").count(NEEDLE)
        if n:
            got[p.relative_to(fake).as_posix()] = n

    assert got["test_oob_dedup_granularity.py"] == 12, got
    assert got["test_brand_new.py"] == 1, got
    violations = _guard_logic(got, MANIFEST)
    assert violations, "真实扫描路径没有报红"
    assert len(violations) >= 2, violations
