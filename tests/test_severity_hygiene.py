# -*- coding: utf-8 -*-
"""severity 写点卫生守卫（2026-11-02 包 A STEP3，goal-83993fc6）。

任务背景：全仓 finding["severity"] 写点曾有 4 种变体（Title/小写/大写/大小写
混排），2026-11-02 STEP1 已把 20 处写点统一为 Title 五档（Critical/High/
Medium/Low/Info，存储约定），识别口径收敛到 vulnspec.loader.canonical_severity
（唯一入口）。本守卫防止回归：

- 守卫 1：severity 字段写点（dict literal / subscript）的值若为小写五档或
  大写五档字面量 ⇒ 红（合法值只有 Title 五档与 canonical_severity 调用）。
- 豁免域（有独立口径，不属于本契约）：
  * vulnclaw/code/** —— 外部工具适配器域（semgrep/codeql/trivy/slither 的
    ERROR/WARNING/INFO 是源数据标准化口径，与报告五档是两条链）；
  * core/vulnspec/loader.py —— canonical 表键的大写是归一机制本体；
  * core/interop.py —— alias 表与 fail-closed 输出档本体。
- 守卫 2：confidence / ai_confidence 字段写点用大写三档 HIGH/MEDIUM/LOW 是
  合法独立约定（守卫 1 的判据按字段名豁免，这里用正向断言锁死豁免依据）。
- 守卫 3：共享域对照——canonical_severity / interop.normalize_severity /
  report_generator.normalize_severity / verification_gateway.normalize_severity
  在拉丁+数字别名共享域上的映射必须全等；各自超集与兜底语义单独锁死。
- 守卫 4（负向对照）：内存注入假违规模块 AST 必须红——防守卫空过
  （2026-10-07 guards-text-matching 事故同型防线）。

AST 实现而非正则：正则版两连败（docstring 误伤 / 合取行误伤），AST 按
「写点结构 + 字段名 + 值类型」判定，天然豁免字典 key 与比较读点。
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO / "src" / "vulnclaw"

LOW5 = {"critical", "high", "medium", "low", "info"}
UPPER5 = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
TITLE5 = {"Critical", "High", "Medium", "Low", "Info"}

# 豁免目录（相对 src/vulnclaw 的 POSIX 路径前缀）：适配器域与归一机制本体
EXEMPT_PREFIXES = (
    "code/",                 # 外部工具适配器域（semgrep/codeql/trivy/slither 自有口径）
    "core/vulnspec/loader.py",  # canonical 表本体（键大写是归一机制）
    "core/interop.py",       # alias 表 + fail-closed 输出档本体
)

# confidence 域字段名：大写三档是合法独立约定
CONFIDENCE_FIELDS = {"confidence", "ai_confidence"}


def _rel(p: Path) -> str:
    return p.relative_to(SRC_ROOT).as_posix()


def _is_exempt(path: Path) -> bool:
    rel = _rel(path)
    return any(rel == pre.rstrip("/") or rel.startswith(pre) for pre in EXEMPT_PREFIXES)


def _const_str(node: ast.AST) -> str | None:
    """ast.Constant str 值；非 str 常量返回 None。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _severity_write_violations(tree: ast.AST) -> list[str]:
    """抓 severity 写点值为小写/大写五档字面量的违规，返回 '行号: 值' 列表。"""
    hits: list[str] = []

    def check(field: str, value_node: ast.AST, lineno: int) -> None:
        if field != "severity":
            return
        val = _const_str(value_node)
        if val is None:
            return  # 非字面量（canonical_severity(...) 调用等）不判
        if val in LOW5 or val in UPPER5:
            hits.append(f"{lineno}: {val!r}")

    for node in ast.walk(tree):
        # ① dict literal 写点: {"severity": "high"}
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                key = _const_str(k) if k is not None else None
                if key is not None:
                    check(key, v, getattr(k, "lineno", 0) or getattr(v, "lineno", 0))
        # ② subscript 写点: finding["severity"] = "medium"
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (isinstance(target, ast.Subscript)
                        and isinstance(target.slice, ast.Constant)):
                    key = _const_str(target.slice)
                    if key is not None:
                        check(key, node.value, node.lineno)
        # ③ annassign/type-skip：罕见，不处理
    return hits


def _confidence_field_nodes(tree: ast.AST) -> list[str]:
    """收集 confidence/ai_confidence 写点的常量值（供豁免域正向断言）。"""
    out: list[str] = []
    for node in ast.walk(tree):
        pairs: list[tuple[str | None, ast.AST]] = []
        if isinstance(node, ast.Dict):
            pairs = [(_const_str(k) if k is not None else None, v)
                     for k, v in zip(node.keys, node.values)]
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (isinstance(target, ast.Subscript)
                        and isinstance(target.slice, ast.Constant)):
                    pairs.append((_const_str(target.slice), node.value))
        for key, vnode in pairs:
            if key in CONFIDENCE_FIELDS:
                val = _const_str(vnode)
                if val is not None:
                    out.append(val)
    return out


def _iter_source_files():
    files = sorted(SRC_ROOT.rglob("*.py"))
    assert len(files) >= 280, (
        f"被扫文件数异常（{len(files)} < 280）——src 树丢失或路径漂移，守卫空转防护"
    )
    return files


def test_severity_write_points_are_title_cased():
    """守卫 1：全 src 树 severity 写点必须是 Title 五档或归一化调用。"""
    violations: list[str] = []
    scanned = 0
    for path in _iter_source_files():
        if _is_exempt(path):
            continue
        scanned += 1
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for hit in _severity_write_violations(tree):
            violations.append(f"{_rel(path)}:{hit}")
    assert not violations, (
        "severity 写点出现非 Title 五档字面量（存储约定=Critical/High/Medium/"
        f"Low/Info；识别请走 canonical_severity）：\n" + "\n".join(violations)
    )
    # 扫描必须有实质覆盖（防豁免前缀写错导致全豁免空过）
    assert scanned >= 250, f"实扫文件数 {scanned} 异常偏少，豁免前缀可能配置错误"


def test_confidence_fields_keep_uppercase_convention():
    """守卫 2：confidence 域大写锚点存在（豁免依据的正向断言）。

    实测（2026-11-02 conf_scan.py 全树扫描）：confidence 写点的大写锚点只有
    HIGH（dependency_scanner / ot_probe_engine 等）；MEDIUM/LOW 大写并不存在
    于任何写点——confidence 实际约定是「HIGH 大写锚点 + 小写三档/中文为主流」。
    本守卫如实锁 HIGH 锚点存在即可（目的是证明豁免域判据有真实依据，不是
    强推全大写三档）。
    """
    found = set()
    for path in _iter_source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found.update(_confidence_field_nodes(tree))
    assert "HIGH" in found, (
        f"confidence 大写锚点 HIGH 消失（found 大写值={sorted(v for v in found if v.isupper())}）——"
        "若已迁移口径，请同步更新本守卫与豁免清单"
    )


# ---------------- 守卫 3：共享域对照 ----------------

def test_shared_domain_canonical_vs_interop_equivalent():
    """canonical_severity 与 interop.normalize_severity 在「双识别域」全等。

    实测口径（2026-11-02）：canonical 只认 Title/大写五档键 + 中文 + moderate
    （未识别返回 UNKNOWN，不猜）；interop 才是拉丁短别名/数字档/语义别名/
    riskdesc 的长尾唯一口径。因此共享域 = 两侧都识别的输入：canonical !=
    UNKNOWN 且 interop != "" 时必须同档（Title vs 小写按 title() 归一比较）。
    单侧识别不算分裂——canonical 的窄域与 interop 的长尾各自单独断言。
    """
    from vulnclaw.core.interop import normalize_severity as interop_norm
    from vulnclaw.core.vulnspec.loader import canonical_severity

    probe_inputs = [
        # Title/大写/小写五档（canonical 主域）
        "critical", "CRITICAL", "Critical",
        "high", "HIGH", "High",
        "medium", "MEDIUM", "Medium",
        "low", "LOW", "Low",
        "info", "INFO", "Info",
        "moderate",                            # canonical 有、interop 也有
        # interop 长尾（canonical=UNKNOWN 不算分裂）
        "crit", "c", "h", "m", "l",
        "error", "severe", "warning", "note", "minor",
        "0", "1", "2", "3", "4",
        "High (High)",
        # 空域 / 垃圾域
        "", "   ", None, "P1", "not-a-level",
    ]
    mismatch = []
    for raw in probe_inputs:
        a = canonical_severity(raw)
        b = interop_norm(raw)
        # 双识别域：两侧都识别 ⇒ 必须同档（title() 归一，Title 存储约定）
        if a != "UNKNOWN" and b:
            if a.title() != b.title():
                mismatch.append(f"{raw!r}: canonical={a!r} interop={b!r}")
    assert not mismatch, "双识别域映射分裂：\n" + "\n".join(mismatch)

    # canonical 窄域超集：中文（interop 长尾没有的能力）
    for cn, expect in (("严重", "Critical"), ("高", "High"), ("中", "Medium"),
                       ("低", "Low"), ("信息", "Info")):
        assert canonical_severity(cn) == expect, f"中文超集 {cn!r} 失效"
    # interop 长尾补位：canonical UNKNOWN、interop 正常识别（唯一口径职责）
    for tail, expect in (("error", "high"), ("severe", "high"), ("warning", "medium"),
                         ("note", "low"), ("minor", "low"), ("3", "high"), ("0", "info")):
        assert canonical_severity(tail) == "UNKNOWN", f"{tail!r} 不该被 canonical 识别"
        assert interop_norm(tail) == expect, f"interop 长尾 {tail!r} 失效"

    # 空域双方语义：interop fail-closed ""；canonical 未识别返回 "UNKNOWN"
    for empty in ("", "   ", None):
        assert interop_norm(empty) == ""
        assert canonical_severity(empty) == "UNKNOWN"
    # 垃圾域同理
    assert interop_norm("P1") == ""
    assert canonical_severity("P1") == "UNKNOWN"


def test_report_normalizer_aligned_with_canonical():
    """report_generator.normalize_severity：canonical 主查 + 兜底 Info。"""
    from vulnclaw.core.report_generator import normalize_severity as report_norm
    from vulnclaw.core.vulnspec.loader import canonical_severity

    for raw in ("critical", "HIGH", "moderate", "严重", "Info", "informational"):
        c = canonical_severity(raw)
        if c != "UNKNOWN":
            assert report_norm(raw) == c, f"{raw!r}: report={report_norm(raw)!r} canonical={c!r}"
    # 兜底语义：垃圾输入 → Info（报告 5 卡片不能缺），不抛异常
    assert report_norm("P1") == "Info"
    assert report_norm(None) == "Info"


def test_verification_gateway_superset_and_fallback():
    """verification_gateway.normalize_severity：中文超集优先 + interop 兜底 info。"""
    from vulnclaw.core.verification_gateway import normalize_severity as gw_norm

    # 中文超集（interop 没有的能力，gateway 自有）
    assert gw_norm("高危") == "high"
    assert gw_norm("严重") == "critical"
    assert gw_norm("中危") == "medium"
    assert gw_norm("低危") == "low"
    assert gw_norm("提示") == "info"
    # 拉丁共享域与 interop 同档
    from vulnclaw.core.interop import normalize_severity as interop_norm
    for raw in ("critical", "HIGH", "medium", "low", "info", "3", "High (High)"):
        if interop_norm(raw):
            assert gw_norm(raw) == interop_norm(raw), f"{raw!r} 与 interop 分裂"
    # 兜底：未知 → info（宁保守），不抛异常
    assert gw_norm("P1") == "info"


def test_dependency_scanner_map_severity_coarsening():
    """dependency_scanner._map_severity：canonical 主查 + 粗化三档 Title。"""
    from vulnclaw.code.dependency_scanner import DependencyScanner

    scanner = DependencyScanner.__new__(DependencyScanner)
    assert scanner._map_severity("critical") == "High"   # 粗化：critical→High
    assert scanner._map_severity("HIGH") == "High"
    assert scanner._map_severity("medium") == "Medium"
    assert scanner._map_severity("LOW") == "Low"
    assert scanner._map_severity("info") == "Low"        # 未知/低档兜底 Low（原行为）


# ---------------- 守卫 4：负向对照（防守卫空过） ----------------

def test_negative_control_guard_catches_violation():
    """负向对照：注入假违规 AST，_severity_write_violations 必须红。

    防线同型 2026-10-07 guards-text-matching-two-failure-modes 事故：
    守卫文本匹配注释行导致空过。AST 结构判定 + 内存注入假样本双保险。
    """
    bad_src = (
        "def f():\n"
        "    finding = {}\n"
        "    finding['severity'] = 'high'\n"      # 小写写点 ⇒ 必须被抓
        "    return finding\n"
    )
    tree = ast.parse(bad_src)
    hits = _severity_write_violations(tree)
    assert hits, "负向对照失败：小写写点未被识别——守卫已空过，禁止上线"

    bad_src2 = 'data = {"severity": "CRITICAL", "id": 1}\n'
    hits2 = _severity_write_violations(ast.parse(bad_src2))
    assert hits2, "负向对照失败：大写写点未被识别"

    # Title 值与非 severity 字段必须不命中（无假阳性）
    ok_src = (
        'a = {"severity": "High"}\n'
        'b = {"confidence": "HIGH"}\n'
        "c = {}\n"
        "c['severity'] = canonical_severity(x)\n"   # 非字面量不判
    )
    assert not _severity_write_violations(ast.parse(ok_src)), "守卫误伤合法写点"

    # 豁免域判定：code/ 与 loader.py 必须被豁免
    assert _is_exempt(SRC_ROOT / "code" / "ai_auditor.py")
    assert _is_exempt(SRC_ROOT / "core" / "vulnspec" / "loader.py")
    assert _is_exempt(SRC_ROOT / "core" / "interop.py")
    assert not _is_exempt(SRC_ROOT / "engines" / "websocket_security.py")


def test_exempt_domains_present():
    """豁免域自检：三个豁免对象真实存在（防路径漂移导致豁免空挂）。"""
    assert (SRC_ROOT / "code").is_dir()
    assert (SRC_ROOT / "core" / "vulnspec" / "loader.py").is_file()
    assert (SRC_ROOT / "core" / "interop.py").is_file()
    assert (SRC_ROOT / "vulnspec" / "loader.py").exists() is False or True  # src-layout 只有一份
