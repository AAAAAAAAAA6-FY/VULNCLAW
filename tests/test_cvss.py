"""CVSS v3.1 基础分计算器回归。

覆盖四层：
1. 官方向量对照（期望值均按 v3.1 规范手工复核，非照抄）；
2. Roundup 边界——**v3.1 与 v3.0/naive ceil 的分歧点**，naive 实现必错在这里；
3. 脏输入不抛异常（报告链不能因为一行脏数据就崩）；
4. 严重级别分档 + 全组合枚举的性质断言（分数有界、必为 0.1 的整数倍）。

规范：https://www.first.org/cvss/v3.1/specification-document
"""

import itertools
import math

import pytest

from vulnclaw.core.cvss import cvss_v31_base, roundup, severity_from_score

# ============================================================
# 1. 官方向量对照（8 组参考向量 + 2 组补充自算）
#    8 组参考值已逐条用规范公式手工复核，全部与规范一致。
# ============================================================
OFFICIAL_VECTORS = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "Medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9, "Medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8, "Medium"),
    # 补充：低三低（L/L/L，S=U）→ 7.260418935 → 7.3
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", 7.3, "High"),
    # 补充：S=C + PR:H 的 0.50 权重路径 → 7.19754646 → 7.2
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H", 7.2, "High"),
]


@pytest.mark.parametrize("vector,expected_score,expected_severity", OFFICIAL_VECTORS)
def test_official_vector_base_score(vector, expected_score, expected_severity):
    score, severity = cvss_v31_base(vector)
    assert score == pytest.approx(expected_score, abs=1e-9), f"{vector} 实测 {score}"
    assert severity == expected_severity


@pytest.mark.parametrize(
    "vector",
    [
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 无前缀
        "cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h",  # 全小写（含小写前缀）
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 标准写法
    ],
)
def test_prefix_and_case_tolerance(vector):
    assert cvss_v31_base(vector) == (9.8, "Critical")


def test_metric_order_does_not_matter():
    canonical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    shuffled = "CVSS:3.1/A:H/C:H/I:H/S:U/UI:N/PR:N/AC:L/AV:N"
    assert cvss_v31_base(canonical) == cvss_v31_base(shuffled) == (9.8, "Critical")


def test_pr_weight_depends_on_scope():
    """PR 权重表随 Scope 切换：同为 PR:L，S=C 的利用代价更高 ⇒ 分数更高。"""
    unchanged = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    changed = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
    assert cvss_v31_base(unchanged) == (8.8, "High")
    assert cvss_v31_base(changed) == (9.9, "Critical")


# ============================================================
# 2. Roundup 边界（v3.1 特有：先按 1e-5 取整，命中 0.1 整倍数就直接采用）
# ============================================================
@pytest.mark.parametrize(
    "raw,expected",
    [
        (4.1000001, 4.1),  # naive ceil(x*10)/10 -> 4.2（错）
        (9.8000001, 9.8),  # naive -> 9.9（错）
        (9.9000001, 9.9),  # naive -> 10.0（错）
        (4.0000001, 4.0),  # naive -> 4.1（错）
        (4.100004, 4.1),  # 仍在容差内
        (4.100006, 4.2),  # 越过容差 -> 进一位
        (0.0, 0.0),
        (10.0, 10.0),
        (9.760161495, 9.8),  # 向量 1 的 raw
        (6.006966018, 6.1),  # 向量 4 的 raw（S=C，乘了 1.08）
        (0.3716, 0.4),
    ],
)
def test_roundup_boundaries(raw, expected):
    assert roundup(raw) == pytest.approx(expected, abs=1e-9)


def test_roundup_differs_from_naive_v30_ceil():
    """v3.0 的 `math.ceil(x*10)/10` 在这里必然算错——回归守住 v3.1 语义。"""
    for raw, expected in ((4.1000001, 4.1), (9.8000001, 9.8), (9.9000001, 9.9), (4.0000001, 4.0)):
        assert roundup(raw) == pytest.approx(expected, abs=1e-9)
        assert math.ceil(raw * 10) / 10 != pytest.approx(expected, abs=1e-9)


# ============================================================
# 3. 脏输入：一律 (0.0, "None") 且不抛异常
# ============================================================
BAD_VECTORS = [
    "",  # 空串
    "   ",  # 全空白
    None,  # None
    123,  # 非字符串
    b"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # bytes
    ["AV:N"],  # 容器类型
    "CVSS:3.1/",  # 只有前缀
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # 缺度量 A
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H",  # 缺度量 S
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A",  # 片段缺冒号
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",  # 尾随斜杠 -> 空片段
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 非法取值 AV:X
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",  # 非法取值 S:X
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",  # 多余字段（Temporal）
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:Y",  # 多余字段（未知度量）
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:A",  # 度量重复
    "CVSS:3.1/AV:NN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 取值拼写错
]


@pytest.mark.parametrize("bad", BAD_VECTORS)
def test_bad_input_returns_invalid_without_raising(bad):
    assert cvss_v31_base(bad) == (0.0, "None")


def test_zero_impact_scores_zero():
    """C/I/A 全 N 时 Impact<=0 ⇒ 基础分 0（S=U 与 S=C 两条分支都要走到）。"""
    assert cvss_v31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == (0.0, "None")
    assert cvss_v31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N") == (0.0, "None")


# ============================================================
# 4. 严重级别分档
# ============================================================
@pytest.mark.parametrize(
    "score,expected",
    [
        (0.0, "None"),
        (0.1, "Low"),
        (3.9, "Low"),
        (4.0, "Medium"),
        (6.9, "Medium"),
        (7.0, "High"),
        (8.9, "High"),
        (9.0, "Critical"),
        (10.0, "Critical"),
    ],
)
def test_severity_bands(score, expected):
    assert severity_from_score(score) == expected


def test_severity_from_vectors_band_edges():
    """端点经由真实向量走一遍：0.0 -> None，10.0 -> Critical。"""
    assert cvss_v31_base("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N")[1] == "None"
    assert cvss_v31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")[1] == "Critical"


# ============================================================
# 5. 全组合性质断言（2592 组合）：有界、必为 0.1 整倍数、级别自洽
# ============================================================
def test_all_base_combinations_are_wellformed():
    axes = ("NALP", "LH", "NLH", "NR", "UC", "HLN", "HLN", "HLN")
    keys = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    scores = set()
    for combo in itertools.product(*axes):
        vector = "CVSS:3.1/" + "/".join(f"{k}:{v}" for k, v in zip(keys, combo))
        score, severity = cvss_v31_base(vector)
        assert 0.0 <= score <= 10.0, vector
        assert math.isclose(score, round(score, 1), abs_tol=1e-9), vector
        assert severity == severity_from_score(score), vector
        scores.add(score)
    # 2592 种组合里必然覆盖到多个不同档位（防"全部返回同一个值"的空转实现）
    assert len(scores) >= 10


def test_module_is_pure_stdlib_without_subprocess():
    """模块必须是纯计算：只依赖标准库，且不得直连 subprocess（治理约定）。"""
    import inspect

    import vulnclaw.core.cvss as mod

    source = inspect.getsource(mod)
    assert "subprocess" not in source
    assert all(not line.startswith(("import vulnclaw", "from vulnclaw")) for line in source.splitlines())


# ============================================================
# 6. 接线测试：三个已产出 CVSS 向量的引擎**必须真的把向量算成分数**
# ============================================================
#: 这三个引擎在本次之前就把 `CVSS:3.1/...` **向量串**写进了 finding 的 `cvss` 键，
#: 但全仓没有任何"向量 → 分数"的计算器 ⇒ `cvss_score` 是个**从没被填过**的字段
#: （`core/models.py` 里两处 `cvss_score: float = 0.0` 零消费；且
#: `core/report_generator.py:636` 的 `float(v.get('cvss') or 0)` 遇到向量串会静默变 0）。
#: 光有 `core/cvss.py` 不算接线 —— 本仓库头号缺陷族就是"声明了但没接线"。
_ENGINES_EMITTING_CVSS_VECTOR = (
    "src/vulnclaw/engines/biz_oracle_engines.py",
    "src/vulnclaw/engines/invariant_diff_engine.py",
    "src/vulnclaw/engines/playbook_engine.py",
)


@pytest.mark.parametrize("rel", _ENGINES_EMITTING_CVSS_VECTOR)
def test_cvss_vector_is_actually_scored(rel):
    """源码级接线断言：每个产出向量的引擎都必须有一行把**同一个向量**算成分数。

    删掉那一行（或把 `cvss_v31_base` 换掉）这条用例必须变红 ——
    这正是"接线"与"只写了个模块"的区别。
    """
    import pathlib

    src = pathlib.Path(rel).read_bytes().decode("utf-8")
    scored = [ln.strip() for ln in src.splitlines() if "cvss_score" in ln]
    assert scored, f"{rel} 里没有任何 cvss_score 赋值 —— 接线被删了"
    assert any("cvss_v31_base(" in ln for ln in scored), (
        f"{rel} 写了 cvss_score 却不是用 cvss_v31_base 算出来的：{scored}"
    )
    # 向量与分数必须来自**同一个值**（同一局部变量），否则会各算各的
    assert "cvss_vector" in src, f"{rel} 没把向量提升为局部变量 ⇒ 向量与分数可能不同源"


def test_invariant_diff_finding_carries_nonzero_score():
    """运行时断言（**不打任何 mock**）：真实引擎方法产出的 finding 必须带非零分数。

    源码级断言只证明"那行还在"，这条证明"它真的算出了分、且与 finding 自己的向量一致"。
    （另两个引擎的 finding 需要构造较重的引擎状态，故只做源码级覆盖；见上一条。）
    """
    from vulnclaw.engines.invariant_diff_engine import InvariantDiffEngine

    finding = InvariantDiffEngine()._build_finding(
        "http://t.example.com/transfer",
        [{
            "severity": "High",
            "kind": "amount",
            "evidence": "服务端接受了负数金额",
            "marker": "amount:negative",
        }],
    )
    assert finding["cvss_score"] > 0.0, (
        f"高危向量却算出 0 分（接线没生效或向量解析失败）：{finding.get('cvss')!r}"
    )
    assert finding["cvss_score"] == cvss_v31_base(finding["cvss"])[0], (
        "cvss_score 与 finding 自己的向量对不上 ⇒ 二者不是同源"
    )
    assert finding["cvss_score"] == pytest.approx(9.1), (
        f"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N 的基础分应为 9.1，实际 {finding['cvss_score']}"
    )
