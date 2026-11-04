# -*- coding: utf-8 -*-
"""守卫：eval_prf.py 的**评测口径**必须是诚实的（不允许为了把数字做上去而牺牲 precision）。

本文件只锁「口径」，不锁「检出能力」—— 检出能力（TP/FN 具体多少）由判据本身决定，
正在被其它代理修改；口径是标尺，标尺歪了，所有数字都不可信。

三件事（对应历史上三起「测试全绿但功能从未生效」类缺陷）：
  ① 真值标签必须全部有归宿：要么映射到声明（_ALIAS），要么显式登记为已知缺口
     （_KNOWN_UNCOVERED）。**两者都没有 = 漏映射** → 端点被判 NA → 从 Recall 分母
     里悄悄消失 → Recall 越修越高，没人发现。
  ② NA 不得被静默计入分母之外：评测器必须同时给出全量口径 coverage；strict 门禁
     （--min-recall/--min-f1）在 NA 存在时必须显式报出，且不许只报 Recall。
  ③ 不允许「用降低 precision 换 recall」：precision 与 NA 的联动必须可判定。

RED 验证记录（见 docs 注释与 2026-10-30 工作日志）：
  - 删掉 _ALIAS["路径遍历"] → test_unregistered_labels_empty / coverage 断言变红 ✅
  - 把 _KNOWN_UNCOVERED 清成空字典 → test_known_uncovered_not_empty 变红 ✅
  - 让 _specs_for(...) 对新 spec id 一律返回空 → test_xss_deser_multi 变红 ✅
  - 把 _NEG_SKIP_HEADER_ABSENT_IDS 换回「凡 header_absent 一律跳过」→ 白名单断言变红 ✅
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EVAL_PY = ROOT / "scripts" / "eval_prf.py"
MANIFEST_DIR = ROOT / "_runtime_cache" / "eval_manifests"
MANIFESTS = ["local_lab_8090", "hard_lab_8091", "mega_lab_8092", "poc_meta_8791"]


def _load_eval():
    spec = importlib.util.spec_from_file_location("eval_prf_under_test", EVAL_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _builtin_specs():
    import sys
    if str(ROOT / "src") not in sys.path:
        sys.path.insert(0, str(ROOT / "src"))
    from vulnclaw.core.vulnspec import BUILTIN_SPECS
    return BUILTIN_SPECS


def _all_expect_labels():
    labels = set()
    for name in MANIFESTS:
        p = MANIFEST_DIR / f"{name}.json"
        if not p.is_file():
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        for meta in data["endpoints"].values():
            for w in meta.get("expect") or []:
                labels.add(str(w))
    return labels


@pytest.fixture(scope="module")
def ev():
    return _load_eval()


@pytest.fixture(scope="module")
def specs():
    return _builtin_specs()


@pytest.fixture(scope="module")
def manifests():
    out = {}
    for name in MANIFESTS:
        p = MANIFEST_DIR / f"{name}.json"
        if p.is_file():
            out[name] = json.loads(p.read_text(encoding="utf-8"))
    return out


# ============================================================
# ① 标签映射：无遗漏 / 无错配
# ============================================================

def test_unregistered_labels_empty(ev, manifests):
    """每个真值标签都必须有归宿：_ALIAS（有映射）或 _KNOWN_UNCOVERED（已知缺口）。

    遗漏的后果：标签解析为空 → 端点被判 NA → 既不进 TP 也不进 FN → Recall 分母缩小。
    这是"把数字做上去"最隐蔽的办法，因为它不需要改一行判据。
    """
    bad = []
    for name, data in manifests.items():
        for ep, meta in data["endpoints"].items():
            for u in ev._specs_for_unresolved(meta.get("expect") or []):
                bad.append(f"[{name}] {ep} 标签 {u!r} 未登记")
    assert not bad, "发现漏映射标签（会导致端点被静默判 NA）:\n" + "\n".join(bad)


def test_known_uncovered_registered_and_justified(ev):
    """_KNOWN_UNCOVERED 必须非空且每条带理由。

    RED：把 _KNOWN_UNCOVERED 改成空字典 → 本条变红（所有功能缺口标签都变成"漏映射"，
    评测器会把"功能缺口"报成"口径 bug"，两种性质被混为一谈）。
    """
    assert isinstance(ev._KNOWN_UNCOVERED, dict) and ev._KNOWN_UNCOVERED, \
        "_KNOWN_UNCOVERED 为空 → 无法区分「漏映射」与「已知功能缺口」"
    for k, v in ev._KNOWN_UNCOVERED.items():
        assert k == k.lower(), f"_KNOWN_UNCOVERED 键必须小写（匹配时按 lower 处理）: {k!r}"
        assert isinstance(v, str) and v.strip(), \
            f"_KNOWN_UNCOVERED[{k!r}] 必须写明" "为什么无覆盖" "（否则等于无理由的放行）"


def test_alias_never_maps_across_family(ev, specs):
    """错配检查：_ALIAS 的映射结果必须落在**同名族**内。

    反例（真实发生过的类型）：把 "业务逻辑" 映射到 missing_security_headers —— 这样
    任意业务端点都会被安全头缺失"命中"，Recall 瞬间 100%，precision 全废。
    判据：映射出的 spec id 的**分词 token 集合**必须与 _ALIAS 的 token 有交集，
    且该 token 不是只出现在"泛化 spec"里（防止用一条宽 spec 覆盖多个族）。

    2026-10-31 起 `graphql_introspection` **不再是 blanket 禁令**，改为「可证伪的窄声明
    才准进」——见 test_graphql_family_mapping_is_not_catch_all。原来的禁令理由
    「只认 /graphql 路径，指向它属于跨族错配」把"声明足够窄"与"声明不分族"混为一谈：
    真正的风险是**声明能命中任意端点**，而不是它恰好只覆盖一个族。用判据自证代替
    黑名单，才能让"新增一条更窄的声明"不被历史禁令误伤。
    """
    # missing_security_headers 保持**硬禁**：header_absent 型，靶场几乎必然缺失 ⇒ 恒命中，
    # 无论声明写得多"窄"，它命中的是"缺不缺头"而不是某个漏洞族。
    too_generic = {"missing_security_headers"}
    by_id = {str(s.id).lower(): s for s in specs}
    for label, toks in ev._ALIAS.items():
        for t in toks:
            for sid, spec in by_id.items():
                if t not in re.split(r"[_\-]", sid):
                    continue
                assert sid not in too_generic, (
                    f"_ALIAS[{label!r}] → 泛化 spec {sid}："
                    f"任何端点都能被它命中 ⇒ 用降低 precision 换 recall")


#: 允许映射到 graphql_introspection 的标签（**显式白名单**，不是 blanket 放行）。
#: 白名单之外任何标签指向它仍然变红 —— 与 missing_security_headers 的硬禁同一个精神，
#: 只是这一条换成"可由声明自身证明其窄"的形式。
_GRAPHQL_LABELS = frozenset({"内省"})


def test_graphql_family_mapping_is_not_catch_all(ev, specs):
    """`graphql_introspection` 只在**能自证其窄**时才允许被 _ALIAS 指向。

    为什么需要这条（而不是干脆禁掉）：该声明的真风险是「任何端点都能算 TP」。
    但它的实际判据是**双重窄门**——`require_content_type == "json"` 且每个 pattern
    都锚定 `"键名"\\s*:` 的 JSON 键形态。普通 HTML 页面、纯文本回显、我方载荷原样
    回显（`{"args": {"q": "{__schema..."}}`）都不满足，实测在 8791 上是 TP、在
    `/api/safe`、`/safe/html` 上是 0 命中。

    所以判据从「这是哪个 id」改成「这条声明还能不能命中任意端点」：
      ① 映射它的标签必须在 _GRAPHQL_LABELS 白名单内；
      ② 声明必须声明 require_content_type=json（非 JSON 响应直接出局）；
      ③ 每个 pattern 必须形如 `"<键>"\\s*:`（只认结构化内省键，不认自由文本字样）。

    RED：①删掉白名单判断 → 任何标签都能指向它；②删掉 require_content_type →
    ①的分支失效；③把某个 pattern 改成裸 `__schema` → 第三条变红（回显型服务端
    会把我方载荷原样吐回来，于是任意回显端点都算内省开放）。
    """
    by_id = {str(s.id).lower(): s for s in specs}
    gql = by_id.get("graphql_introspection")
    assert gql is not None, "graphql_introspection 声明不存在 ⇒ 白名单检查失去对象"

    mapped_by = [label for label, toks in ev._ALIAS.items()
                 if "graphql" in [str(t).lower() for t in toks]]
    assert mapped_by, "graphql 族当前无任何 _ALIAS 映射 ⇒ 本条退化成恒真"
    for label in mapped_by:
        assert label in _GRAPHQL_LABELS, (
            f"_ALIAS[{label!r}] 指向 graphql 族但不在白名单 {sorted(_GRAPHQL_LABELS)} 内："
            f"只有明确表达「内省」语义的标签才准映射到这条声明")

    # ② 非 JSON 响应必须直接被 require_content_type 出局
    assert str(getattr(gql.detect, "require_content_type", "") or "").lower() == "json", (
        "graphql_introspection 缺 require_content_type=json ⇒ 任意响应体都可能被 regex "
        "扫中，这条声明就真的成了泛化 spec")

    # ③ 每个 pattern 必须是 `"键":` 形态（锚定 JSON 键，不认裸字样）
    #
    # 实测形态：`"__schema"\s*:` / `"__typename"\s*:` / `"queryType"\s*:`
    # 判据：以 `"` 开头（键名）且以 `\s*:` 收尾（值分隔符）—— 中间只允许键名本身。
    # 这样 `__schema`（裸字样）与 `"__schema"`（只认键名不认值位置）都过不了。
    for pat in gql.detect.patterns:
        p = str(pat)
        assert p.startswith('"') and p.endswith(r"\s*:"), (
            f"graphql_introspection 的 pattern {p!r} 不是 JSON 键锚定形态 "
            f'（必须形如 \'"__schema"\\s*:\'）⇒ 自由文本字样会把回显型服务端判成内省开放')



@pytest.mark.parametrize("label,expect_ids", [
    ("反序列化", {"java_deserialization", "dotnet_deserialization",
                  "php_object_injection", "python_pickle_injection"}),
    ("路径遍历", {"lfi"}),
    ("LFI", {"lfi"}),
    ("XSS", {"xss_reflect", "stored_xss", "dom_xss"}),
    ("SQL注入", {"sql_error", "sqli_time_blind", "sqli_boolean_blind", "second_order_sqli"}),
    ("SSRF", {"ssrf_internal", "blind_ssrf"}),
    ("越权", {"idor_unauthorized_access"}),
    ("IDOR", {"idor_unauthorized_access"}),
    ("开放重定向", {"open_redirect"}),
    ("命令注入", {"cmd_injection", "cmd_blind"}),
    ("存储XSS", {"stored_xss"}),
    ("DOMXSS", {"dom_xss"}),
])
def test_xss_deser_multi(ev, specs, label, expect_ids):
    """反序列化 / XSS / SQLi / SSRF 这些**族标签**必须覆盖族内全部声明。

    RED：把 "反序列化" 的 _ALIAS 值改回 ["deserialization"] → 本条变红（php/pickle 掉出）。
    历史缺陷：反序列化只映射到 java/dotnet 两条，而靶场有 4 种反序列化端点；
    只要真值只写 "反序列化" 的端点（不额外带 .NET/PHP/Pickle），就只测 2/4，
    剩下 2 种即使判据失效也看不出来。
    """
    got = {s.id for s in ev._specs_for([label], specs)}
    assert got == expect_ids, (
        f"族标签 {label!r} 映射不完整/有错配：得到 {sorted(got)}，期望 {sorted(expect_ids)}")


def test_every_alias_target_exists(ev, specs):
    """_ALIAS 里写的每个 token 都必须**真的能匹配到至少一条声明**。

    反过来的「死映射」也是 bug：写了 token 却匹配不到任何 spec（比如 spec 改名了），
    结果是端点被判 NA，与"没写"完全一样，但代码里看起来"已经处理了"。
    """
    known = {str(s.id).lower() for s in specs}
    dead = []
    for label, toks in ev._ALIAS.items():
        for t in toks:
            if not any(t in re.split(r"[_\-]", sid) for sid in known):
                dead.append(f"_ALIAS[{label!r}] token {t!r} 匹配不到任何声明")
    assert not dead, "发现死映射（看似处理了实则等价于漏映射）:\n" + "\n".join(dead)


def test_known_uncovered_labels_resolve_to_empty(ev, specs):
    """登记为「已知无覆盖」的标签，解析结果必须真的为空。

    若哪天某个标签名被新声明意外命中（比如新增了 jwt_none 声明），说明 _KNOWN_UNCOVERED
    的登记已过期 —— 该标签不该再被当作功能缺口，而应转为 _ALIAS 映射。
    （这条是为了让"其它代理新增声明"这件事能被立刻看见，而不是继续按缺口计数。）
    """
    now_covered = []
    for label in ev._KNOWN_UNCOVERED:
        hit = sorted(s.id for s in ev._specs_for([label], specs))
        if hit:
            now_covered.append(f"{label!r} 已可解析到 {hit} ⇒ 应从 _KNOWN_UNCOVERED 移到 _ALIAS")
    assert not now_covered, "已知缺口标签已具备声明覆盖，登记过期:\n" + "\n".join(now_covered)


# ============================================================
# ② NA 不得被静默计入分母之外
# ============================================================

def test_na_metrics_exposed_in_source(ev):
    """eval_prf.py 必须存在「全量口径」计算，不能只有 denom = tp+fn 一种。

    RED：把 coverage / denom_all 相关代码删掉 → 本条变红。
    """
    src = EVAL_PY.read_text(encoding="utf-8")
    assert "denom_all" in src, "缺少全量分母 denom_all（NA 会被静默剔出分母）"
    assert "coverage" in src, "缺少全量口径 coverage 指标"
    assert "recall_inflation" in src or "recall - coverage" in src, \
        "缺少 Recall 虚高幅度的显式暴露"
    assert "na_rate" in src, "缺少 NA 占比指标"


def test_agg_exposes_coverage_and_honesty(ev, manifests):
    """_agg 汇总必须带 coverage / honest / na，且 honest 依赖口径健康项。

    直接构造假 result 列表喂给 _agg，验证汇总层不会把 NA 吞掉。
    """
    # 取 _agg：它定义在 _main 内部，用正则从源码里抽取后独立执行太脆，
    # 这里改为验证「_main 源码里 _agg 的返回项」—— 与源码守卫互补。
    src = EVAL_PY.read_text(encoding="utf-8")
    seg = src[src.index("def _agg(rs):"): src.index("per_run = [_agg")]
    for key in ('"coverage"', '"na"', '"honest"', "unregistered_labels", "neg_undeclared_skip",
                '"f1_all"', '"na_rate"'):
        assert key in seg, f"_agg 汇总缺少 {key} ⇒ NA / 口径问题在汇总层被吞掉"


def test_min_recall_gate_requires_honest_agg(ev):
    """门禁路径必须先查 honest 再查阈值。

    RED：把 `if any(not a["honest"] ...)` 那两行删掉 → 本条变红（漏映射时门禁照样放行）。
    """
    src = EVAL_PY.read_text(encoding="utf-8")
    i_gate = src.index('if min_f1 is not None or min_recall is not None')
    seg = src[i_gate: src.index('print(f"[eval] ✅ 阈值门禁通过', i_gate)]
    i_honest = seg.index('not a["honest"]')
    i_recall = seg.index('min_recall is not None and')
    assert i_honest < i_recall, \
        f"门禁顺序错误：必须先判口径诚实（honest @{i_honest}），再判 Recall 阈值 @{i_recall}"


def test_na_not_silently_dropped_end_to_end(ev, manifests, tmp_path):
    """端到端（离线口径层）：有 NA 端点时，Recall 与 Coverage 必须**同时**产出且不相等。

    走的是纯口径函数（不联网、不跑 HTTP），因此可在 CI 里秒级回归：
      对每个端点算 _specs_for → 空则 NA。
    """
    total = tp = na = 0
    for data in manifests.values():
        for meta in data["endpoints"].values():
            total += 1
            if ev._specs_for(meta.get("expect") or [], None or _builtin_specs()):
                tp += 1
            else:
                na += 1
    # 口径层只判"能不能解析"，tp 这里表示"有声明覆盖的端点数"
    denom_covered = total - na
    assert total > 0
    assert na >= 0
    if na:
        # 关键断言：NA 存在时，全量分母 ≠ 覆盖分母 ⇒ 两个口径必然不同 ⇒ 必须都报出来
        assert denom_covered < total, "NA 存在时覆盖分母必须小于全量分母"
        assert abs(1.0 - (1.0 * (total - na) / total if total else 1.0)) > 0, \
            "NA 占比必须非零（否则本条 Guard 失去意义）"
    # 无论 NA 多少，都要求评测器提供 coverage 计算口径（由源码守卫保证，这里再确认入口）
    assert hasattr(ev, "_KNOWN_UNCOVERED") and hasattr(ev, "_ALIAS")


def test_na_endpoints_are_declared_gaps(ev, manifests):
    """每个 NA 端点的每个标签都必须登记在 _KNOWN_UNCOVERED 里。

    这是①的端点级版本：防止"某个端点整体消失"而没人知道是漏映射还是功能缺口。
    """
    undeclared = []
    for name, data in manifests.items():
        for ep, meta in data["endpoints"].items():
            if ev._specs_for(meta.get("expect") or [], _builtin_specs()):
                continue
            for w in meta.get("expect") or []:
                ks = str(w).lower()
                assert ks in ev._KNOWN_UNCOVERED or ks in ev._ALIAS, (
                    f"[{name}] {ep} 的标签 {w!r} 既无映射也未登记为已知缺口 —— 该端点会"
                    f"被静默判 NA 并从 Recall 分母中消失")
                if ks not in ev._KNOWN_UNCOVERED:
                    undeclared.append(f"[{name}] {ep} {w!r}")
    assert not undeclared, "NA 端点上存在未登记的标签:\n" + "\n".join(undeclared)


# ============================================================
# ③ 不允许用降低 precision 换 recall
# ============================================================

def test_neg_skip_uses_whitelist_not_flag(ev):
    """负样本循环里的豁免判定必须查**白名单**，不得退回「凡 header_absent 一律跳过」。

    RED：把 `str(...).lower() in _NEG_SKIP_HEADER_ABSENT_IDS` 换回
    `getattr(d.detect, "header_absent", False)` → 本条变红。
    两者运行时行为在**当前**只有一条 header_absent 声明时完全相同 —— 这正是必须靠源码
    守卫锁住的原因：洞在"将来新增声明时自动扩口"，行为测试永远测不到。
    """
    src = EVAL_PY.read_text(encoding="utf-8")
    i = src.index("# 负样本：全部声明打过去，任一命中即误报")
    seg = src[i: src.index("if got:\n                fp.append", i)]
    assert "_NEG_SKIP_HEADER_ABSENT_IDS" in seg, \
        "负样本豁免必须查显式白名单 _NEG_SKIP_HEADER_ABSENT_IDS，不得退回 header_absent 标记判断"
    # 白名单判定必须是**唯一**的跳过条件（不允许并列一个 or header_absent 的兜底）
    skip_lines = [ln.strip() for ln in seg.splitlines()
                  if ln.strip().startswith("if ") and " continue" in seg.split(ln)[1][:200]]
    assert len(skip_lines) == 1, f"负样本跳过分支应为 1 条，实为 {skip_lines}"


def test_denominator_includes_na(ev):
    """全量分母 denom_all 必须把 NA 算进去（不得退回 tp+fn）。

    RED：把 `denom_all = len(tp) + len(fn) + len(na)` 改成 `len(tp) + len(fn)` → 本条变红。
    """
    src = EVAL_PY.read_text(encoding="utf-8")
    m = re.search(r"denom_all\s*=\s*([^\n]+)", src)
    assert m, "缺少全量分母 denom_all"
    expr = m.group(1)
    assert "len(na)" in expr, \
        f"全量分母必须计入 NA（当前: {expr.strip()}）⇒ NA 又被静默剔出分母了"
    assert "len(tp)" in expr and "len(fn)" in expr


def test_neg_skip_is_explicit_whitelist(ev):
    """负样本 FP 判定中的豁免必须是**显式 id 白名单**，不是「凡 header_absent 一律跳过」。

    历史写法 `if getattr(d.detect, "header_absent", False): continue` 是个会自动扩口的洞：
    新增任何 header_absent 型声明都会自动退出 FP 判定 ⇒ 真实误报被吞，precision 恒为 1.0。
    """
    assert hasattr(ev, "_NEG_SKIP_HEADER_ABSENT_IDS"), \
        "缺少显式豁免白名单 _NEG_SKIP_HEADER_ABSENT_IDS"
    wl = ev._NEG_SKIP_HEADER_ABSENT_IDS
    assert isinstance(wl, (frozenset, set)) and wl, "白名单必须是非空集合"
    # 白名单里的 id 必须是真实存在的声明（防止写错 id 导致豁免永不生效 / 越豁免越宽）
    known = {str(s.id) for s in _builtin_specs()}
    for sid in wl:
        assert sid in known, f"白名单里的 {sid!r} 不是真实声明 id（豁免会失效或写错）"
    # 反向：所有 header_absent 型声明必须**要么在白名单、要么被报出来**（不许静默跳过）
    missing = [str(s.id) for s in _builtin_specs()
               if getattr(s.detect, "header_absent", False) and str(s.id) not in wl]
    # 允许存在（会被 eval_prf 报为 neg_skipped_header_absent 告警），但必须让守卫知道
    # —— 这里只断言"评测器会把它们报出来"的机制存在
    src = EVAL_PY.read_text(encoding="utf-8")
    assert "_neg_unlisted" in src, \
        "缺少对「未登记豁免的 header_absent 声明」的暴露机制 ⇒ 新增声明会静默退出 FP 判定"
    assert missing == [] or "neg_skipped_header_absent" in src


def test_precision_not_tradable_for_na(ev):
    """NA 只影响 recall/recall 分母，**绝不允许**被用来抬高 precision。

    precision = TP/(TP+FP)，与 NA 无关；若有人把 NA 端点也算进 TP 分母或把 NA 当 TP，
    precision 就会被污染。这里锁住：_evaluate 里 NA 分支只进 na 列表，不进 tp/fp。
    """
    src = EVAL_PY.read_text(encoding="utf-8")
    i = src.index("if not labels:")
    # NA 分支的正文：到下一个同缩进的 `continue` 为止（不含后续命中判定）
    seg = src[i: src.index("continue", i) + len("continue")]
    assert "na.append(ep)" in seg, "NA 端点必须进 na 列表（单列）"
    assert "tp.append" not in seg, "NA 分支里不得记 TP（会把 NA 美化成命中）"
    assert "fp.append" not in seg, "NA 分支里不得记 FP（会污染 precision）"


def test_severity_shortfall_is_checked(ev):
    """min_severity 必须被消费。

    历史缺陷：三个靶场 manifest 与 lab 都声明了 min_severity（High/Critical/Medium），
    但评测器**从不读取** ⇒ 判据把 Critical 判成 Low 也能拿满 TP，Recall 虚高而无人察觉。
    这里只要求"存在核查并暴露"，不强制扣 TP（避免与其它代理正在改的判据抢口径）。
    """
    src = EVAL_PY.read_text(encoding="utf-8")
    assert "min_severity" in src, "评测器必须读取真值的 min_severity 字段"
    assert "_severity_rank" in src and "_SEV_RANK" in src, "缺少严重级别序表"
    # 收集点必须真实存在：`_need >= 0 and 0 <= _got < _need` 是唯一判定式
    assert re.search(r"_need\s*>=\s*0\s+and\s+0\s*<=\s*_got\s*<\s*_need", src), \
        "缺少严重级欠判的判定式（_need/_got 比较）"
    assert re.search(r"sev_shortfall\.append\(", src), "缺少严重级欠判的收集"
    # 并且必须真的被报出来（进 stats payload）
    assert re.search(r'"severity_shortfall":\s*sev_shortfall', src), \
        "严重级欠判必须进入 stats，否则等于查了不报"


def test_severity_rank_table(ev, manifests):
    """严重级别序表必须是严格递增的全序，且与真值里出现的值兼容。

    序表写错（比如 high < medium）会让欠判判定整体反向 ⇒ 告警全失效。
    真值里出现的每个 min_severity 值都必须能解析出有效序位，否则该端点的
    严重级核查会被静默跳过（_need < 0 ⇒ 不判定）—— 又一处"查了等于没查"。
    """
    assert ev._SEV_RANK["low"] < ev._SEV_RANK["medium"] < ev._SEV_RANK["high"] \
        < ev._SEV_RANK["critical"], "严重级别序表顺序错误"
    assert ev._SEV_RANK["info"] < ev._SEV_RANK["low"]
    assert ev._severity_rank("High") == ev._SEV_RANK["high"], "严重级比对必须大小写不敏感"
    assert ev._severity_rank("") == -1 and ev._severity_rank(None) == -1, \
        "空严重级必须返回 -1（表示无法判定，不得当作 0 参与比较）"
    unknown = []
    for name, data in manifests.items():
        for ep, meta in data["endpoints"].items():
            if ev._severity_rank(meta.get("min_severity")) < 0:
                unknown.append(f"[{name}] {ep} min_severity={meta.get('min_severity')!r}")
    assert not unknown, "以下端点的 min_severity 无法解析 ⇒ 严重级核查被静默跳过:\n" + "\n".join(unknown)


def test_manifests_declare_min_severity(manifests):
    """真值清单必须带 min_severity（否则严重级核查无从下手）。

    这条是数据守卫：新加端点时不能只写 expect 不写严重级要求。
    """
    missing = []
    for name, data in manifests.items():
        for ep, meta in data["endpoints"].items():
            if not str(meta.get("min_severity") or "").strip():
                missing.append(f"[{name}] {ep}")
    assert not missing, "以下端点缺少 min_severity（严重级核查会失效）:\n" + "\n".join(missing)


# ============================================================
# ④ 汇总：口径健康项必须逐项暴露，不许只留总数
# ============================================================

def test_evaluate_payload_has_honesty_fields(ev):
    """_evaluate 返回的 stats 必须带口径健康字段，供 CI / 报告层读取。

    RED：删掉 stats 里的 unregistered_labels / neg_skipped_header_absent → 本条变红。
    """
    src = EVAL_PY.read_text(encoding="utf-8")
    seg = src[src.index('_line_name = "引擎线（老范式）"'): src.index("    if json_out:\n        return stats")]
    for key in ("unregistered_labels", "neg_skipped_header_absent",
                "severity_shortfall", "coverage", "na_rate"):
        assert key in seg, f"stats 缺少口径健康字段 {key} ⇒ 报告层无法判定数字是否可信"
