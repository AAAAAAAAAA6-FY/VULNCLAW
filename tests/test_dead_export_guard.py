# -*- coding: utf-8 -*-
"""tests/test_dead_export_guard.py -- 阶段 4/5 模块死导出守卫

系统性 AST 扫描发现 50 个导出中 12 个零消费者。
这条守卫把扫描结果冻结：新导出如果没消费者，CI 里红。
"""
import ast
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "vulnclaw"

_WATCH = [
    SRC / "ai" / "orchestration" / "scheduling_autonomy.py",
    SRC / "ai" / "orchestration" / "planning" / "capability_verifiers.py",
    SRC / "ai" / "orchestration" / "planning" / "capabilities.py",
    SRC / "core" / "experiment_spec.py",
]

_ALLOWED = {
    "reset_registration_state",
    "accumulate_budget",
    "digest_payload",
    "iter_actions",
    "log_autonomy_decision",
    "assert_not_forbidden_to_llm",
    "ForbiddenToLLM",
    "verify_artifact_retrievable",
    "verify_identity_binding",
    "verify_internal_service_response",
    "verify_oob_callback_observed",
    "verify_webshell_executed",
    # 注册表模式：以下 verifier 仅被本模块 BUILTIN_VERIFIERS 字典引用，
    # 外部经注册表键消费（"redis_info_observed"/"cross_role_verified"），
    # 文本扫描天然看不到 —— 与上方 verify_* 先例同类。
    "verify_redis_info_observed",
    "verify_cross_role",
}


def _collect():
    exports = {}
    for f in _WATCH:
        rel = str(f.relative_to(SRC)).replace(os.sep, ".")
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.iter_child_nodes(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not node.name.startswith("_"):
                    exports.setdefault(node.name, []).append(rel)
    return exports


def _consumers(name, defs):
    found = set()
    for sf in SRC.rglob("*.py"):
        rel = str(sf.relative_to(SRC)).replace(os.sep, ".")
        skip = False
        for d in defs:
            prefix = d.rsplit(".", 1)[0]
            if rel.startswith(prefix):
                skip = True
                break
        if skip:
            continue
        try:
            if name in sf.read_text(encoding="utf-8", errors="replace"):
                found.add(rel)
        except OSError:
            pass
    return found


def test_no_new_dead_exports():
    exports = _collect()
    dead = []
    for name, defs in sorted(exports.items()):
        if name in _ALLOWED:
            continue
        consumers = _consumers(name, defs)
        if not consumers:
            dead.append(name + " <- " + str(defs))
    assert not dead, (
        str(len(dead)) + " new dead exports:\n" + "\n".join(dead)
        + "\n\nFix: wire up or add to _ALLOWED with reason")


def test_existing_consumers_still_exist():
    exports = _collect()
    for name in ("verify_capability_effects", "classify_task_autonomy",
                 "summarize_autonomy", "bundle_inner_budget_s",
                 "clamp_bundle_inner_budget"):
        if name not in exports:
            continue
        consumers = _consumers(name, exports[name])
        assert consumers, name + " existing consumer deleted => broken chain"


def test_allowed_exceptions_not_abused():
    assert 0 < len(_ALLOWED) < 50, (
        "Allowed list abnormal: " + str(len(_ALLOWED)))
