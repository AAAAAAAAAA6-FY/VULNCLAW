# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""P2-4 守卫：引擎优先级的**唯一权威在治目**，代码不再持有分数表。

## 本守卫钉死什么（四条，缺一即失去意义）

1. **治目有该字段**：`tool_directory.yaml::engine_priority.engines` 存在且非空。
   没有它 ⇒ taskgen 退回内置兜底，治目改分**静默无效**（本仓库"声明≠接线"缺陷族）。
2. **解析表 == 预期快照**：`resolve_engine_priority()` 在若干 tech/apis 环境下
   逐引擎逐值等于写死的预期值。快照**故意写死**（不是从治目现算），否则守卫
   会跟着实现一起漂移 —— 那是同义反复，不是守卫。
3. **taskgen 不再有那个写死字典**：用 **AST**（不是 grep）断言
   `_generate_tasks` 内的 `engine_priority` 字面量**不含任何整数**。
   文本匹配会被注释里的 "sqli": 10 骗过去（本仓库 MEMORY 铁律 A5：文本匹配冒充
   语义分析）；AST 只认真实节点。
4. **RED 对照**：篡改治目里某个值 → 等价性守卫**必须**红。本文件末尾的
   `TestRedControlMutationDetected` 用**内存里的 spec 副本**做篡改（不写盘，
   不动仓库文件），证明"值错了会被抓住"。这是守卫自身的有效性证明。

## 为什么快照要写死

`test_resolved_table_matches_frozen_snapshot` 里的期望值是**迁移前 HEAD 字典的
逐字结果**（由 `_runtime_cache/tmp/verify_equivalence.py` 从 git 源码实测得出）。
写死的意义：它独立于治目与解析器——两边任何一方改了，都会在这里炸出来。
如果从治目现算期望值，那么"治目写错 8 → 解析器也读 8"会让守卫误判通过。
"""
from __future__ import annotations

import ast
import pathlib

import pytest

try:
    import yaml
except Exception:  # pragma: no cover - 环境缺 yaml 时守卫应报错而非静默跳过  # noqa: BLE001 - [probe] yaml 不可导入时置 None，由后续断言判
    yaml = None

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"
_YAML = _SRC / "vulnclaw" / "core" / "data" / "tool_directory.yaml"
_TASKGEN = _SRC / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"


# ------------------------------------------------------------------
# 快照：迁移前 HEAD 字典的实测结果（**不得由实现现算**）
# ------------------------------------------------------------------
# 来源：`git show HEAD:src/.../phases_taskgen.py` 的内联字典，在下列环境下逐项求值，
# 与治目解析表比对得到 1500 格 0 diff（25 个环境）。这里固定三个**有区分度**的环境，
# 覆盖：全默认基线 / tech 条件命中 / apis 条件命中。
_SNAPSHOT_EMPTY_TECH = {
    # 空 tech_stack、空 apis —— 全部取基线分
    "sqli": 8, "xss": 9, "lfi": 7, "rfi": 6, "cmdi": 8, "nosql": 5, "ssti": 6,
    "ssrf": 7, "xxe": 6, "idor": 8, "jwt": 7, "oauth": 7, "graphql": 5,
    "file_upload": 8, "el_injection": 6, "hpp": 7, "cors": 6, "security_headers": 5,
    "race_condition": 7, "open_redirect": 7, "crlf": 6, "ldap": 6, "host_header": 6,
    "info_leak": 7, "business_logic": 8, "cache_poison": 5, "session": 5,
    "deserialization": 7, "dotnet_deserialization": 4, "container_security": 5,
    "websocket_security": 6, "api_security": 6, "api_version": 5,
    "xpath_injection": 5, "ssi_injection": 5, "prototype_pollution": 4, "csrf": 7,
    "web_cache_deception": 6, "jsonp_hijacking": 5, "log4shell": 5,
    "fastjson_deserialization": 4, "struts2_ognl": 4, "spring4shell": 4,
    "view_state": 4, "spring_actuator": 5, "source_code_leak": 6,
    "auth_enumeration": 6, "shiro_rememberme": 4, "spring_cloud_gateway": 4,
    "container_platform_exposure": 5, "admin_console_exposure": 4,
    "backup_file_leak": 6, "swagger_api_doc": 5, "prometheus_metrics": 4,
    "rate_limit": 5, "verb_tampering": 5, "deep_chimera": 7, "state_chain": 6,
    "parsing_shadow": 6, "business_probe": 7,
}

_SNAPSHOT_PHP = dict(_SNAPSHOT_EMPTY_TECH)
_SNAPSHOT_PHP.update({"sqli": 10, "lfi": 9, "rfi": 8, "ssti": 8,
                      "xpath_injection": 7, "ssi_injection": 7})

_SNAPSHOT_JAVA_APIS = dict(_SNAPSHOT_EMPTY_TECH)
_SNAPSHOT_JAVA_APIS.update({
    "sqli": 10, "nosql": 7, "ssti": 8, "xxe": 8, "el_injection": 8,
    "dotnet_deserialization": 4, "log4shell": 8, "fastjson_deserialization": 8,
    "struts2_ognl": 7, "spring4shell": 7, "spring_actuator": 7,
    "shiro_rememberme": 6, "xpath_injection": 7, "admin_console_exposure": 6,
    "graphql": 7, "swagger_api_doc": 7,
    # ⚠️ spring_cloud_gateway 在此环境**仍是 4**：它的条件是 "spring" 或 "gateway"，
    #    而本环境的 tech 是 `java/17 tomcat`（不含 spring/gateway）⇒ 基线 4 才对。
    #    这条是"条件不命中"的锚点，不能想当然按 java 抬到 8。
    "spring_cloud_gateway": 4,
})


def _load_section():
    assert yaml is not None, "PyYAML 不可用，无法校验治目（守卫不能静默降级）"
    data = yaml.safe_load(_YAML.read_text(encoding="utf-8")) or {}
    assert isinstance(data, dict), f"治目解析结果不是 dict: {type(data)}"
    return data.get("engine_priority")


def _resolve(tech_lower: str, apis_text: str) -> dict:
    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
    spec, why = tg._load_engine_priority_spec()
    assert spec is not None, f"taskgen 读不到治目 engine_priority 段: {why}"
    return tg.resolve_engine_priority(
        spec, tech_lower=tech_lower, apis_text=apis_text,
        keys=tg._ENGINE_PRIORITY_KEYS)


# ==================================================================
# 1) 治目必须有该字段
# ==================================================================
class TestRegistryDeclaresField:
    def test_section_exists_and_is_non_empty(self):
        """治目 `engine_priority.engines` 必须存在、非空、且带 version。"""
        section = _load_section()
        assert isinstance(section, dict), (
            "治目缺少 engine_priority 段 —— 引擎优先级的唯一权威必须在此声明；"
            "缺失时 taskgen 会静默退回内置兜底，改治目将**毫无效果**")
        engines = section.get("engines")
        assert isinstance(engines, dict) and engines, (
            f"engine_priority.engines 为空或非法: {type(engines)}")
        assert len(engines) >= 50, f"引擎数异常偏少（{len(engines)}），疑似解析失效"
        assert int(section.get("version") or 0) >= 1, "缺 version 字段"

    def test_every_engine_has_int_priority(self):
        """逐引擎：`priority` 必须是 int（1-10），条件规则结构必须合法。"""
        engines = _load_section()["engines"]
        bad = []
        for name, node in engines.items():
            if not isinstance(node, dict):
                bad.append((name, "节点不是 dict"))
                continue
            pri = node.get("priority")
            if not isinstance(pri, int) or isinstance(pri, bool) or not 1 <= pri <= 10:
                bad.append((name, f"priority 非法: {pri!r}"))
            rules = node.get("priority_by_tech")
            if rules is None:
                continue
            if not isinstance(rules, list):
                bad.append((name, "priority_by_tech 不是 list"))
                continue
            for rule in rules:
                if not isinstance(rule, dict):
                    bad.append((name, "规则不是 dict"))
                    continue
                when = rule.get("when")
                then = rule.get("then")
                if not isinstance(when, dict) or not (
                        "tech_any" in when or "apis_contains" in when):
                    bad.append((name, f"规则缺 tech_any/apis_contains: {when!r}"))
                if not isinstance(then, int) or isinstance(then, bool):
                    bad.append((name, f"then 非 int: {then!r}"))
        assert not bad, f"治目 engine_priority 结构非法: {bad}"

    def test_registry_keys_equal_mirror_order(self):
        """治目键顺序 == taskgen 的 `_ENGINE_PRIORITY_KEYS` 镜像顺序。

        顺序有意义：`_score_param_engines` 用**稳定排序**，同分引擎的出队序等于池的
        声明顺序 ⇒ 重排会改变实际执行顺序（等价性守卫会红，这里提前给出定位信息）。
        """
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
        registry_keys = list(_load_section()["engines"].keys())
        mirror = list(tg._ENGINE_PRIORITY_KEYS)
        assert registry_keys == mirror, (
            "治目引擎键顺序与 taskgen 键镜像不一致（同分引擎出队序会变）：\n"
            f"  治目独有/错位: {[k for k in registry_keys if k not in mirror]}\n"
            f"  镜像独有/错位: {[k for k in mirror if k not in registry_keys]}\n"
            f"  首个不同位置: "
            f"{next((i for i, (a, b) in enumerate(zip(registry_keys, mirror)) if a != b), '长度不同')}")

    def test_fallback_spec_mirrors_registry(self):
        """内置兜底 spec 必须与治目**同键同顺序**（兜底不能偷偷少几个引擎）。"""
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
        registry_keys = list(_load_section()["engines"].keys())
        fallback_keys = list(tg._FALLBACK_ENGINE_PRIORITY_SPEC["engines"].keys())
        assert fallback_keys == registry_keys, (
            "内置兜底 spec 与治目键集/顺序不一致（治目坏掉时行为会悄悄退化）：\n"
            f"  兜底独有: {[k for k in fallback_keys if k not in registry_keys]}\n"
            f"  治目独有: {[k for k in registry_keys if k not in fallback_keys]}")


# ==================================================================
# 2) 解析表 == 预期快照（与实现无关的独立期望值）
# ==================================================================
class TestResolvedTableMatchesFrozenSnapshot:
    def test_empty_tech_baseline(self):
        assert _resolve("", "") == _SNAPSHOT_EMPTY_TECH

    def test_php_conditions(self):
        assert _resolve("php/7.4", "") == _SNAPSHOT_PHP

    def test_java_plus_apis_conditions(self):
        got = _resolve("java/17 tomcat", "['/graphql', '/api']")
        assert got == _SNAPSHOT_JAVA_APIS

    def test_legacy_loose_matching_is_preserved(self):
        """历史宽松子串匹配必须**原样保留**（改精确匹配=行为变更，不在本次范围）。

        'java' 命中 'javascript'、'go' 命中 'django' —— 这两条是既有语义，
        搬家时若被"顺手修正"，调度分数会变（那是另一项需要单独实测的变更）。
        """
        js = _resolve("javascript", "")
        assert js["sqli"] == 10, "javascript 里含 java ⇒ sqli 应仍取 10（历史语义）"
        assert js["prometheus_metrics"] == 4, "javascript 不含 go ⇒ 仍取基线 4"
        dj = _resolve("django", "")
        assert dj["prometheus_metrics"] == 6, "django 里含 go ⇒ prometheus 应仍取 6"

    def test_apis_condition(self):
        assert _resolve("", "['/graphql']")["graphql"] == 7
        assert _resolve("", "['/']")["graphql"] == 5
        assert _resolve("", "['/api/v1']")["swagger_api_doc"] == 7
        assert _resolve("", "['/gateway']")["swagger_api_doc"] == 5


# ==================================================================
# 3) taskgen 不再有写死字典（AST，不是 grep）
# ==================================================================
def _generate_tasks_engine_priority_literal():
    """取 `_generate_tasks` 内 `engine_priority = {...}` 字面量节点（AST）。"""
    tree = ast.parse(_TASKGEN.read_text(encoding="utf-8", errors="replace"))
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name != "_generate_tasks":
            continue
        for stmt in node.body:
            if not (isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict)):
                continue
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "engine_priority":
                    return stmt.value
    return None


class TestNoHardcodedScoreTable:
    def test_literal_has_no_int_values(self):
        """`_generate_tasks` 里的 engine_priority 字面量**不得含任何整数**。

        这是"分数已搬走"的机械判据。用 AST 而非 grep：注释里出现 `"sqli": 10`
        的说明文字不该被误判（也不能让真实写死的整数被注释掩盖）。
        """
        literal = _generate_tasks_engine_priority_literal()
        assert literal is not None, (
            "找不到 _generate_tasks 内的 engine_priority 字面量 —— 键镜像被删除会让"
            "既有静态可达性守卫（test_engines_core）失去判据，属破坏性改动")
        offenders = []
        for key, value in zip(literal.keys, literal.values):
            name = getattr(key, "value", "<dynamic>")
            if isinstance(value, ast.Constant) and value.value is None:
                continue
            offenders.append((name, ast.dump(value)[:60]))
        assert not offenders, (
            "engine_priority 字面量里仍有非 None 值 —— 分数又漏回代码了"
            f"（治目才是唯一权威）: {offenders}")

    def test_all_scores_come_from_registry_call(self):
        """`_generate_tasks` 必须真的调用解析器（不是留着键镜像却没人读）。"""
        src = _TASKGEN.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src)
        calls = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name):
                    calls.add(fn.id)
                elif isinstance(fn, ast.Attribute):
                    calls.add(fn.attr)
        assert "load_engine_priority_table" in calls, (
            "taskgen 未调用 load_engine_priority_table —— 分数表没有从治目读取，"
            "治目改了也不会生效（声明≠接线）")

    def test_source_note_is_structured_not_log_text(self):
        """「用了哪个来源」必须是**结构化**记录，不能只靠日志文本。

        判据落在日志字符串上就没法被机器读，也不可被报告引用 —— 本仓库对
        "用文本当判据"有过多次教训（MEMORY 铁律 A5）。
        """
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
        table = tg.load_engine_priority_table(tech_lower="php", apis_text="")
        info = tg._ENGINE_PRIORITY_SCORE_SOURCE
        assert info.get("source") == "tool_directory", (
            f"治目可用时来源应为 tool_directory，实际 {info!r}")
        assert info.get("count") == len(table) >= 50, f"解析出的表异常: {info!r}"
        note = tg._engine_priority_source_note()
        assert "tool_directory.yaml" in note and "治目" in note, note


# ==================================================================
# 4) RED 对照：篡改治目里的值 ⇒ 守卫必须红
# ==================================================================
class TestRedControlMutationDetected:
    """证明本守卫**真的会红**（不是永远绿的空壳）。

    做法：拿内存里的 spec 深拷贝，改掉一个引擎的分数，再走同一条解析路径，
    断言它**不再等于**冻结快照。不写盘、不动仓库文件 —— RED 对照不该污染仓库。
    """

    def test_value_mutation_breaks_snapshot(self):
        import copy
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

        spec, why = tg._load_engine_priority_spec()
        assert spec is not None, why
        mutated = copy.deepcopy(spec)
        # 把 sqli 的基线分改错（8 → 7），条件规则保留
        mutated["engines"]["sqli"]["priority"] = 7
        got = tg.resolve_engine_priority(
            mutated, tech_lower="", apis_text="",
            keys=tg._ENGINE_PRIORITY_KEYS)
        assert got != _SNAPSHOT_EMPTY_TECH, (
            "把 sqli 基线分改错后解析表仍与快照相等 —— 本守卫对值变化**不敏感**，"
            "等价性证明是假的")
        assert got["sqli"] == 7 and _SNAPSHOT_EMPTY_TECH["sqli"] == 8

    def test_condition_mutation_breaks_snapshot(self):
        """篡改**条件规则**（而不是基线分）同样必须被抓住。"""
        import copy
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

        spec, why = tg._load_engine_priority_spec()
        assert spec is not None, why
        mutated = copy.deepcopy(spec)
        # 原规则：php ⇒ lfi 9。改成 php ⇒ lfi 8（弱化 tech 条件语义）
        mutated["engines"]["lfi"]["priority_by_tech"][0]["then"] = 8
        got = tg.resolve_engine_priority(
            mutated, tech_lower="php", apis_text="",
            keys=tg._ENGINE_PRIORITY_KEYS)
        assert got != _SNAPSHOT_PHP, "篡改 tech 条件后仍等于快照 —— 条件语义未被守卫覆盖"
        assert got["lfi"] == 8 and _SNAPSHOT_PHP["lfi"] == 9

    def test_key_removal_breaks_snapshot(self):
        """删掉一个引擎（键缺失）也必须被抓住（否则兜底少引擎无人发现）。"""
        import copy
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

        spec, why = tg._load_engine_priority_spec()
        assert spec is not None, why
        mutated = copy.deepcopy(spec)
        mutated["engines"].pop("sqli", None)
        got = tg.resolve_engine_priority(
            mutated, tech_lower="", apis_text="",
            keys=tg._ENGINE_PRIORITY_KEYS)
        assert "sqli" not in got
        assert got != _SNAPSHOT_EMPTY_TECH

    @pytest.mark.parametrize("env,expected_key,expected_val", [
        ("tech_lower='php'", "lfi", 9),
        ("tech_lower='java'", "xxe", 8),
        ("tech_lower='node'", "nosql", 7),
        ("tech_lower=''", "sqli", 8),
    ])
    def test_spot_checks(self, env, expected_key, expected_val):
        """抽样点：每条 tech 条件规则的命中/不命中两侧各有一个锚点。"""
        ns = {}
        exec(env, {}, ns)  # noqa: S102 - 测试内构造参数，env 是上方参数化常量
        got = _resolve(ns["tech_lower"], "")
        assert got[expected_key] == expected_val, f"{env}: {expected_key}={got[expected_key]}"


# ==================================================================
# 5) 既有静态守卫的判据仍在（键镜像不是白留的）
# ==================================================================
class TestMirrorActuallyDrivesRuntime:
    def test_runtime_pool_keys_equal_mirror(self):
        """运行时 `engine_priority` 的键 == 镜像元组 == 治目键（三者同源）。"""
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
        src = _TASKGEN.read_text(encoding="utf-8", errors="replace")
        literal = _generate_tasks_engine_priority_literal()
        ast_keys = [k.value for k in literal.keys if isinstance(k, ast.Constant)]
        assert ast_keys == list(tg._ENGINE_PRIORITY_KEYS), (
            "AST 读出的键镜像与模块常量不一致（两处会各自漂移）")
        assert ast_keys == list(_load_section()["engines"].keys())
        assert src.count("load_engine_priority_table(") >= 2, (
            "解析器应有定义 + 调用两处")
