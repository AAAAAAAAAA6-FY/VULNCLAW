# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""P2 遗留接线：promptfoo / gatus 数据面旁路（2026-11-26）。

采纳铁律依据（docs/design/TOOL_FUSION_AND_UPDATE_POLICY.md「采纳优先铁律」）：
能抄则抄（docs/reports/ADOPTION_INV_INFRA.md Top5 #3/#4 通道检索结论）→
先声明后落地（tool_directory.yaml 同日 promptfoo/gatus 条目）→ 抄完必记
（.codebuddy/memory/2026-11-26.md）。

两个旁路共用同一形态：平台数据 → 外部工具可消费格式 → run_tool（治理网）
执行 → 结构化契约解析。这就是独立成模块的理由（塞进 utils grab-bag 会重演
5067L 反模式）。

promptfoo（npm 0.126.0；⚠ PyPI 同名 0.2.0 是假包，勿装 PyPI 版）：
    vulnclaw.ai.prompt_registry 的 samples（输入 + expect_contains）
    → promptfoo 配置 YAML（vars → test.vars；expect_contains → 断言
    type: contains）→ run_tool("promptfoo", ["eval", "-c", cfg,
    "--output", out]) → 解析 results（实测 schema version=3）。
    无 LLM key 时 provider=echo（本地确定性回显）——验证的是
    「模板渲染 + 断言链路」本身，不是模型行为。

gatus（v5.38.0，仓库已迁移 gatus-io/gatus → TwiN/gatus）：
    targets → gatus endpoints YAML 导出器（「扫描闭环不动」——只产出配置
    与探活调用，不替代既有监控/复扫路径）。gatus 没有 CLI flag：配置
    路径走 env GATUS_CONFIG_PATH（main.go 实测），smoke 契约 =
    run_tool 超时（timeout=True）⇒ 配置解析通过且 server 已启动。

契约要点（全部实测，0.126.0 / v5.38.0，2026-11-26）：
- promptfoo eval rc：0 = 全部断言通过；100 = 运行成功但有断言失败
  （testFailCount 从 --output JSON 读）；其余 rc = 工具故障。
- 解析聚合口径：Σ prompts[].metrics.{testPassCount,testFailCount,testErrorCount}。
- 空输出 / 坏 JSON / 缺 prompts ⇒ 解析失败（ok=False）——治目 F1
  「rc=0 + 空 = 假成功」在本契约下显式关闭。
- gatus smoke：快速退出 + 输出含 panic ⇒ 配置被拒；日志含
  "Validated N endpoints" 可读出端点数。
"""

import json
import os
import re
from typing import Any, Dict, List, Optional

import yaml

from vulnclaw.config.settings import PROJECT_CACHE_DIR
from vulnclaw.core.logger import logger

__all__ = [
    "PROMPTFOO_VERSION",
    "GATUS_VERSION",
    "GATUS_CONFIG_ENV",
    "PROMPTFOO_OK_RETURNCODES",
    "placeholder_to_nunjucks",
    "export_promptfoo_config",
    "run_promptfoo_eval",
    "parse_promptfoo_results",
    "export_gatus_config",
    "targets_from_report",
    "run_gatus_smoke",
]

PROMPTFOO_VERSION = "0.126.0"
GATUS_VERSION = "5.38.0"
# gatus main.go 实测：无 CLI flag，配置路径只有 env 这一个入口（main.go:22-25）。
GATUS_CONFIG_ENV = "GATUS_CONFIG_PATH"
# promptfoo eval rc 契约（0.126.0 实测）：0=全过；100=运行成功但有断言失败。
PROMPTFOO_OK_RETURNCODES = (0, 100)

GATUS_DEFAULT_INTERVAL = "60s"
GATUS_DEFAULT_CONDITIONS = ["[STATUS] == 200", "[CONNECTED] == true"]

_VALIDATED_RE = re.compile(r"Validated (\d+) endpoints")


def placeholder_to_nunjucks(template: str, var_names: List[str]) -> str:
    """把 prompt_registry 的 {var} 单花括号占位换成 promptfoo 的 {{var}}。

    只替换 var_names 里出现的键（与 prompt_registry._render_with 同键集
    口径），模板里 JSON 示例的 {"index": 0} 等单花括号字面量不受影响。
    """
    out = str(template or "")
    for key in var_names:
        token = "{" + str(key) + "}"
        if token in out:
            out = out.replace(token, "{{" + str(key) + "}}")
    return out


def export_promptfoo_config(prompt_id: str, out_path: str, provider: str = "echo") -> Dict[str, Any]:
    """把一个 prompt 的 samples 导出为 promptfoo 配置 YAML。

    Returns:
        {ok, path, prompt_id, tests, provider, version}；
        未注册 / 无样本 / 模板为空 ⇒ ok=False（结构化，不静默）。
    """
    from vulnclaw.ai.prompt_registry import get_prompt

    spec = get_prompt(prompt_id) or {}
    samples = spec.get("samples") or []
    template = str(spec.get("template") or "")
    if not samples or not template:
        return {"ok": False, "error": "no_samples", "prompt_id": prompt_id}

    var_names: List[str] = []
    for s in samples:
        for k in (s.get("vars") or {}).keys():
            if k not in var_names:
                var_names.append(k)
    pf_prompt = placeholder_to_nunjucks(template, var_names)

    tests: List[Dict[str, Any]] = []
    for s in samples:
        test: Dict[str, Any] = {
            "vars": {str(k): str(v) for k, v in (s.get("vars") or {}).items()},
            "assert": [
                {"type": "contains", "value": str(e)}
                for e in (s.get("expect_contains") or [])
            ],
        }
        if s.get("name"):
            test["description"] = str(s["name"])
        tests.append(test)

    config = {
        "description": (
            f"vulnclaw prompt_registry regression: {prompt_id} (v{spec.get('version')})"
        ),
        "prompts": [pf_prompt],
        "providers": [provider],
        "tests": tests,
    }
    _ensure_parent(out_path)
    with open(out_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False)
    return {
        "ok": True,
        "path": out_path,
        "prompt_id": prompt_id,
        "tests": len(tests),
        "provider": provider,
        "version": spec.get("version"),
    }


def parse_promptfoo_results(json_text: str) -> Dict[str, Any]:
    """解析 promptfoo --output JSON（实测 schema version=3）。

    ok 的语义是「解析契约成立」：JSON 可读、results 存在、prompts 非空且
    聚合出 ≥1 条测试结果。断言失败（failed>0）不算解析失败——那是回归
    信号本身，见 all_passed。
    """
    if not json_text or not str(json_text).strip():
        return {"ok": False, "error": "empty_output"}
    try:
        data = json.loads(str(json_text))
    except (ValueError, TypeError):
        return {"ok": False, "error": "invalid_json"}
    if not isinstance(data, dict):
        return {"ok": False, "error": "invalid_json"}
    results = data.get("results")
    if not isinstance(results, dict):
        return {"ok": False, "error": "missing_results"}
    prompts = results.get("prompts")
    if not isinstance(prompts, list) or not prompts:
        return {"ok": False, "error": "missing_prompts"}
    passed = failed = errors = 0
    for p in prompts:
        if not isinstance(p, dict):
            continue
        m = p.get("metrics") or {}
        try:
            passed += int(m.get("testPassCount") or 0)
            failed += int(m.get("testFailCount") or 0)
            errors += int(m.get("testErrorCount") or 0)
        except (TypeError, ValueError):
            return {"ok": False, "error": "malformed_metrics", "results_version": results.get("version")}
    total = passed + failed + errors
    if total <= 0:
        return {
            "ok": False,
            "error": "no_test_outcomes",
            "results_version": results.get("version"),
        }
    return {
        "ok": True,
        "results_version": results.get("version"),
        "eval_id": data.get("evalId"),
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "total": total,
        "all_passed": failed == 0 and errors == 0,
    }


def _default_workdir() -> str:
    return os.path.join(PROJECT_CACHE_DIR, "promptfoo")


def _ensure_parent(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)


async def run_promptfoo_eval(
    prompt_id: str,
    workdir: Optional[str] = None,
    provider: str = "echo",
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """跑一个 prompt 的 promptfoo 回归（走 run_tool 治理网）。

    阶段化返回：stage ∈ {export, eval, parse}；rc ∈ {0, 100} 时读 --output
    文件解析，文件缺失/解析失败如实 ok=False（F1）。二进制缺席 ⇒
    skipped=True 结构化返回（不静默空转）。
    """
    from vulnclaw.core.tool_registry import run_tool, tool_available

    if not tool_available("promptfoo"):
        logger.info("💡 [data_plane_bypass] promptfoo 不可用，跳过 eval（skipped）")
        return {"ok": False, "skipped": True, "reason": "promptfoo_not_available"}

    wd = workdir or _default_workdir()
    cfg_path = os.path.join(wd, f"pf_{prompt_id}.yaml")
    out_path = os.path.join(wd, f"pf_{prompt_id}.json")
    exported = export_promptfoo_config(prompt_id, cfg_path, provider=provider)
    if not exported.get("ok"):
        return {"ok": False, "stage": "export", **exported}

    res = await run_tool(
        "promptfoo",
        args=["eval", "-c", cfg_path, "--output", out_path],
        timeout=timeout or 300,
    )
    rc = res.get("returncode")
    if rc not in PROMPTFOO_OK_RETURNCODES:
        return {
            "ok": False,
            "stage": "eval",
            "returncode": rc,
            "stderr_tail": str(res.get("stderr") or "")[-400:],
            "timeout": bool(res.get("timeout")),
        }
    try:
        with open(out_path, "r", encoding="utf-8") as f:
            raw = f.read()
    except OSError as exc:
        return {
            "ok": False,
            "stage": "parse",
            "error": f"output_unreadable: {exc}",
            "returncode": rc,
        }
    parsed = parse_promptfoo_results(raw)
    if not parsed.get("ok"):
        return {"ok": False, "stage": "parse", "returncode": rc, **parsed}
    return {
        "ok": True,
        "stage": "eval",
        "returncode": rc,
        "config": cfg_path,
        "output": out_path,
        **{k: v for k, v in parsed.items() if k != "ok"},
    }


def export_gatus_config(targets: List[Dict[str, Any]], out_path: str, port_hint: Optional[int] = None) -> Dict[str, Any]:
    """targets → gatus endpoints YAML。

    每个 target：url 必填（无 scheme 补 http://）；name/group/
    interval/conditions 可选（默认 group=pentest_platform、
    interval=60s、conditions=HTTP 200 探活）。空 targets ⇒ ok=False
    （防空配置假成功）。
    """
    if not targets:
        return {"ok": False, "error": "no_targets"}
    endpoints: List[Dict[str, Any]] = []
    for t in targets:
        if not isinstance(t, dict):
            continue
        url = str(t.get("url") or "").strip()
        if not url:
            continue
        if "://" not in url:
            url = "http://" + url
        ep: Dict[str, Any] = {
            "name": str(t.get("name") or url),
            "url": url,
            "interval": str(t.get("interval") or GATUS_DEFAULT_INTERVAL),
            "conditions": list(t.get("conditions") or GATUS_DEFAULT_CONDITIONS),
        }
        group = str(t.get("group") or "pentest_platform")
        if group:
            ep["group"] = group
        endpoints.append(ep)
    if not endpoints:
        return {"ok": False, "error": "no_valid_targets"}
    _ensure_parent(out_path)
    payload: Dict[str, Any] = {"endpoints": endpoints}
    if port_hint is not None:
        payload["web"] = {"port": int(port_hint)}
    with open(out_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(payload, f, allow_unicode=True, sort_keys=False)
    return {"ok": True, "path": out_path, "endpoints": len(endpoints)}


def targets_from_report(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """从扫描报告提取 gatus 监控 targets（url 去重；name 取 title/type）。"""
    out: List[Dict[str, Any]] = []
    seen = set()
    for v in (report or {}).get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        url = str(v.get("url") or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        out.append({
            "url": url,
            "name": str(v.get("title") or v.get("type") or url)[:120],
        })
    return out


async def run_gatus_smoke(config_path: str, timeout: Optional[int] = None) -> Dict[str, Any]:
    """gatus 配置冒烟：env 传 GATUS_CONFIG_PATH 短时启动，超时杀进程树。

    契约（实测）：run_tool 超时杀进程（error="Timeout after Ns" 或 timeout=True）
    ⇒ 配置解析通过且 server 已启动（冒烟通过）；快速退出 + 输出含 panic
    ⇒ 配置被拒；其余如实报（不猜）。
    """
    from vulnclaw.core.tool_registry import run_tool, tool_available

    if not tool_available("gatus"):
        logger.info("💡 [data_plane_bypass] gatus 不可用，跳过冒烟（skipped）")
        return {"ok": False, "skipped": True, "reason": "gatus_not_available"}

    res = await run_tool(
        "gatus",
        args=[],
        env={GATUS_CONFIG_ENV: config_path},
        timeout=timeout or 20,
    )
    combined = str(res.get("stdout") or "") + str(res.get("stderr") or "")
    m = _VALIDATED_RE.search(combined)
    validated = int(m.group(1)) if m else 0
    # run_tool 超时路径实测（tool_registry._finalize_failure）：无 timeout 键，
    # 只有 error="Timeout after Ns" + returncode=-1 + 空 stdout/stderr。
    err_text = str(res.get("error") or "")
    if ("Timeout after" in err_text) or (res.get("timeout") is True):
        return {
            "ok": True,
            "smoke": "started_then_killed",
            "validated_endpoints": validated,
            "config": config_path,
        }
    rc = res.get("returncode")
    if "panic" in combined or "configuration file not found" in combined:
        return {
            "ok": False,
            "stage": "smoke",
            "returncode": rc,
            "reason": "config_rejected_or_missing",
            "stderr_tail": combined[-400:],
        }
    return {
        "ok": False,
        "stage": "smoke",
        "returncode": rc,
        "stderr_tail": combined[-400:],
    }
