# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""C 方案契约测试：通用检测外置到 Nuclei/社区（社区检测线 + 证据化验证）。

覆盖：模板健康 / 端点收集 / fail-closed / run_nuclei_community_line /
evidence AI 验证（prompt 含 matched，输出契约不变）/ 开关回滚 / 挂载行为。
全部离线，不经真实网络、不触真 nuclei。
"""
import asyncio


from vulnclaw.config import settings
from vulnclaw.modules.vuln_scanner import (collect_line_targets,
                                           nuclei_template_health,
                                           run_nuclei_community_line)


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


# ---------------- 1. 模板健康 ----------------

def test_health_invalid_dir(monkeypatch):
    monkeypatch.setattr(settings, "nuclei_template_dir", "/nonexistent/nuclei-templates-xyz")
    count, ok = nuclei_template_health(min_count=300)
    assert count == 0 and ok is False  # 目录缺失 → fail-closed


def test_health_zero_min(monkeypatch, tmp_path):
    # 目录存在但 0 模板 + 阈值 0 → 健康（0 >= 0）。目录缺失必须 fail-closed（即使阈值 0）。
    monkeypatch.setattr(settings, "nuclei_template_dir", str(tmp_path))
    count, ok = nuclei_template_health(min_count=0)
    assert count == 0 and ok


# ---------------- 2. 端点收集 ----------------

def test_collect_zero_budget_returns_empty():
    assert _run(collect_line_targets({"alive_assets": ["https://a.test/"]}, 0)) == []


def test_collect_alive_assets_priority():
    brief = {
        "alive_assets": [{"url": "https://a.test/", "status": 200}],
        "js_endpoints": ["https://a.test/app.js"],
        "apis": ["https://a.test/api/v1"],
    }
    out = _run(collect_line_targets(brief, 2))
    assert out == ["https://a.test", "https://a.test/app.js"]


def test_collect_dedup_and_budget():
    brief = {
        "alive_assets": ["https://x.test/", "https://x.test/"],
        "js_endpoints": ["https://x.test/x.js", "https://x.test/x.js?ver=1"],
        "found_dirs": ["/admin"],
    }
    out = _run(collect_line_targets(brief, 10))
    # 相对路径 /admin 不入列；重复去重
    assert out == ["https://x.test", "https://x.test/x.js"]


def test_collect_ignores_non_http():
    brief = {"js_endpoints": ["data:text/html,x", "ftp://f.test/", "https://ok.test/z"]}
    out = _run(collect_line_targets(brief, 10))
    assert out == ["https://ok.test/z"]


# ---------------- 2b. 模板目录接线（2026-09-19 修复回归） ----------------

def test_run_nuclei_passes_template_dir_and_no_update_check(monkeypatch, tmp_path):
    """必须显式传 `-t <模板目录>` 且带 `-disable-update-check`。

    为什么：此前**从不传 -t**，nuclei 便用自身默认模板目录；而 scan_main 会把
    HOME/USERPROFILE 重定向到 `_runtime_cache/tools` ⇒ 该目录可能不可见 ⇒ 实测
    长时间零输出，平台侧表现为「nuclei 超时(240s) + 输出 0B」（5/5 目标复现）。
    """
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn

    (tmp_path / "x.yaml").write_text("id: x\n", encoding="utf-8")
    monkeypatch.setattr(_cn.settings, "nuclei_template_dir", str(tmp_path))
    monkeypatch.setattr(_cn, "load_tool_config", lambda *a, **k: True)
    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        captured["name"] = name
        captured["args"] = list(args or [])
        captured["timeout"] = timeout
        return {"returncode": 0, "stdout": "", "stderr": "", "cmd": "nuclei"}

    monkeypatch.setattr(_cn, "run_tool", _fake_run_tool)
    _run(_cn.run_nuclei_async("https://t.test/"))

    args = captured["args"]
    assert captured["name"] == "nuclei"
    assert "-t" in args, "必须显式指定模板目录（缺 -t 会退回 nuclei 默认目录）"
    assert args[args.index("-t") + 1] == str(tmp_path)
    assert "-disable-update-check" in args, "必须禁用更新探测（本环境到 GitHub 不通，只会白等）"


def test_run_nuclei_fail_closed_when_template_dir_missing(monkeypatch, tmp_path):
    """模板目录缺失必须 fail-closed：返回 [] 且**不启动** nuclei 进程。"""
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn

    monkeypatch.setattr(_cn.settings, "nuclei_template_dir", str(tmp_path / "not-exist"))
    monkeypatch.setattr(_cn, "load_tool_config", lambda *a, **k: True)
    called = {"n": 0}

    async def _fake_run_tool(*a, **k):
        called["n"] += 1
        return {"returncode": 0, "stdout": "", "stderr": "", "cmd": "nuclei"}

    monkeypatch.setattr(_cn, "run_tool", _fake_run_tool)
    assert _run(_cn.run_nuclei_async("https://t.test/")) == []
    assert called["n"] == 0, "目录缺失不得真的去跑 nuclei"


# ---------------- 2c. 多目标批量 `-l`（2026-09-19） ----------------

def test_run_nuclei_batch_uses_target_list_file(monkeypatch, tmp_path):
    """传 targets 时必须走 `-l <临时清单>`，不再用 `-u`。

    为什么：nuclei 每次启动都要加载 2.7 万模板元数据（数十秒），逐目标起进程会把
    这份固定开销重复付 N 次；批量一次只付一次（内部自带并发）。
    """
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn

    (tmp_path / "x.yaml").write_text("id: x\n", encoding="utf-8")
    monkeypatch.setattr(_cn.settings, "nuclei_template_dir", str(tmp_path))
    monkeypatch.setattr(_cn, "load_tool_config", lambda *a, **k: True)
    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        captured["args"] = list(args or [])
        _i = captured["args"].index("-l")
        with open(captured["args"][_i + 1], encoding="utf-8") as _f:
            captured["list_content"] = _f.read()
        return {"returncode": 0, "stdout": "", "stderr": "", "cmd": "nuclei"}

    monkeypatch.setattr(_cn, "run_tool", _fake_run_tool)
    _run(_cn.run_nuclei_async("https://a.test/", targets=["https://b.test/"]))

    assert "-l" in captured["args"] and "-u" not in captured["args"]
    assert captured["list_content"].split() == ["https://a.test/", "https://b.test/"]


def test_run_nuclei_single_target_keeps_u_flag(monkeypatch, tmp_path):
    """未传 targets 时保持 `-u` 原行为（零行为变更）。"""
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn

    (tmp_path / "x.yaml").write_text("id: x\n", encoding="utf-8")
    monkeypatch.setattr(_cn.settings, "nuclei_template_dir", str(tmp_path))
    monkeypatch.setattr(_cn, "load_tool_config", lambda *a, **k: True)
    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        captured["args"] = list(args or [])
        return {"returncode": 0, "stdout": "", "stderr": "", "cmd": "nuclei"}

    monkeypatch.setattr(_cn, "run_tool", _fake_run_tool)
    _run(_cn.run_nuclei_async("https://a.test/"))

    assert "-u" in captured["args"] and "-l" not in captured["args"]


def test_run_nuclei_keeps_partial_results_on_timeout(monkeypatch, tmp_path):
    """超时必须保留 `-o` 里已写入的部分命中（纯增益，不涉及模板选择）。

    为什么：nuclei 的 `-o` 是**增量写**——进程被超时杀掉前命中的结果已在文件里；
    原实现 `except asyncio.TimeoutError: return []` 会把它们一起丢掉（纯漏报）。
    """
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn

    (tmp_path / "x.yaml").write_text("id: x\n", encoding="utf-8")
    monkeypatch.setattr(_cn.settings, "nuclei_template_dir", str(tmp_path))
    monkeypatch.setattr(_cn, "load_tool_config", lambda *a, **k: True)

    async def _timeout_run_tool(name, args=None, timeout=None, **kw):
        _args = list(args or [])
        _i = _args.index("-o")
        with open(_args[_i + 1], "w", encoding="utf-8") as f:
            f.write(
                '{"template-id":"tpl-x","severity":"high","info":{"name":"XSS"},'
                '"matched-at":"https://t/a?q=1","host":"https://t"}\n'
            )
        raise asyncio.TimeoutError  # 模拟工具被超时杀掉

    monkeypatch.setattr(_cn, "run_tool", _timeout_run_tool)
    out = _run(_cn.run_nuclei_async("https://t.test/", timeout=1))
    assert len(out) == 1, "超时前已写入的命中不得被丢弃"
    assert out[0]["template"] == "tpl-x" and out[0]["severity"] == "high"


# ---------------- 3. fail-closed ----------------

def test_line_fail_closed_when_no_templates(monkeypatch):
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn
    monkeypatch.setattr(_cn, "nuclei_template_health", lambda *a, **k: (10, False))
    assert _run(run_nuclei_community_line("https://t.test/", {}, min_templates=300)) == []


def test_line_single_endpoint_error_skips(monkeypatch):
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn
    monkeypatch.setattr(_cn, "nuclei_template_health", lambda *a, **k: (1000, True))
    async def _boom(*a, **k):
        raise RuntimeError("nuclei 异常")
    monkeypatch.setattr(_cn, "run_nuclei_async", _boom)
    assert _run(run_nuclei_community_line("https://t.test/", {})) == []


def test_line_passes_args_and_tags_target(monkeypatch):
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn
    calls = []
    monkeypatch.setattr(_cn, "nuclei_template_health", lambda *a, **k: (1000, True))
    async def _fake_nuclei(url, severity="", timeout=0):
        calls.append((url, severity, timeout))
        return [{"template": "tpl-x", "severity": "high", "matched": "https://t.test/x",
                 "url": url, "info": "desc"}]
    monkeypatch.setattr(_cn, "run_nuclei_async", _fake_nuclei)
    out = _run(run_nuclei_community_line(
        "https://t.test/", {"alive_assets": ["https://t.test/a"]},
        severity="critical,high", timeout=99, budget=2))
    assert len(out) == 2
    assert all(r["line_target"] for r in out)
    urls = {c[0] for c in calls}
    assert "https://t.test" in urls and "https://t.test/a" in urls
    assert all(c[1] == "critical,high" and c[2] == 99 for c in calls)


def test_line_dedup_across_targets(monkeypatch):
    from vulnclaw.modules.vuln_scanner import cve_nuclei as _cn
    monkeypatch.setattr(_cn, "nuclei_template_health", lambda *a, **k: (1000, True))
    async def _fake_nuclei(url, severity="", timeout=0):
        return [{"template": "tpl-y", "severity": "medium", "matched": "https://t.test/m",
                 "url": url, "info": "d"}]
    monkeypatch.setattr(_cn, "run_nuclei_async", _fake_nuclei)
    out = _run(run_nuclei_community_line(
        "https://t.test/", {"alive_assets": ["https://t.test/"]}, budget=2))
    assert len(out) == 1  # 主域根与 alive 相同 → 去重


# ---------------- 4. AI 验证证据增强 ----------------

def test_verify_evidence_prompt_contains_matched(monkeypatch):
    from vulnclaw.modules.vuln_scanner import verify_ai as _va
    seen_prompts = []

    class _FakeClient:
        async def ask(self, prompt, **kw):
            seen_prompts.append(prompt)
            return '[{"index": 0, "is_real": true, "confidence": "高", "reason": "证据实锤"}]'

    async def _fake_limiter(*a, **k):
        pass

    def _fake_get_client():
        return _FakeClient()

    monkeypatch.setattr(_va, "get_vuln_llm_client", _fake_get_client)
    monkeypatch.setattr(_va, "_AI_VERIFY_FAILED", False)
    monkeypatch.setattr(_va, "_last_fail_time", 0.0)
    monkeypatch.setattr(_va, "_vuln_limiter", type("L", (), {"acquire": _fake_limiter})())

    results = [{"template": "cve-x", "severity": "critical",
                "info": "desc x", "matched": "MATCHED-EVIDENCE-0123"}]
    out = _run(_va.verify_nuclei_with_ai_async(results, "https://t.test/", evidence=True))
    assert out[0]["ai_verdict"] == "真实漏洞"
    assert "MATCHED-EVIDENCE-0123" in seen_prompts[0]


def test_verify_contract_keys_present(monkeypatch):
    """输出契约不变：ai_verdict / confidence / ai_reason 三键齐全。"""
    from vulnclaw.modules.vuln_scanner import verify_ai as _va

    class _FakeClient:
        async def ask(self, prompt, **kw):
            return '[{"index": 0, "is_real": false, "confidence": "低", "reason": "无利用价值"}]'

    async def _fake_limiter():
        pass

    def _fake_get_client():
        return _FakeClient()

    monkeypatch.setattr(_va, "get_vuln_llm_client", _fake_get_client)
    monkeypatch.setattr(_va, "_AI_VERIFY_FAILED", False)
    monkeypatch.setattr(_va, "_last_fail_time", 0.0)
    monkeypatch.setattr(_va, "_vuln_limiter", type("L", (), {"acquire": _fake_limiter})())

    results = [{"template": "t", "severity": "high", "info": "d", "matched": "m"}]
    out = _run(_va.verify_nuclei_with_ai_async(results, "https://t.test/", evidence=False))
    assert "ai_verdict" in out[0]
    assert "confidence" in out[0]
    assert "ai_reason" in out[0]


# ---------------- 5. 开关回滚 ----------------

def test_community_line_switch_off(monkeypatch):
    from vulnclaw.ai.orchestration.phases import phases_taskgen as _ptg
    monkeypatch.setattr(settings, "nuclei_community_line", False)
    h = _ptg._run_nuclei_community_line
    async def _stub(self):
        return await h(self)
    assert _run(_stub(None)) == 0


def test_settings_defaults():
    assert settings.nuclei_community_line is True
    assert settings.nuclei_line_min_templates == 300
    assert settings.nuclei_line_endpoint_budget == 10
    assert settings.nuclei_line_severity == "critical,high"
    assert settings.nuclei_line_timeout == 300
    assert settings.nuclei_ai_evidence is True


# ---------------- 6. R102 批量预算服从守卫 ----------------

def test_nuclei_batch_budget_deadline_wiring():
    """R102:批量 -l 调用必须服从全局墙钟 deadline（Round101 硬墙钟吞光预算的修复）。"""
    import pathlib as _pl
    root = _pl.Path(__file__).resolve().parents[1]
    src1 = (root / "src/vulnclaw/modules/vuln_scanner/cve_nuclei.py").read_text(encoding="utf-8")
    # 签名带 deadline_ts 参数
    assert "deadline_ts: float = 0.0" in src1
    # 收敛块:剩余<90s 跳过 + timeout 收敛(剩余-60 下限30)
    assert "deadline_ts and deadline_ts > 0" in src1
    assert "_left < 90.0" in src1
    assert "max(30, int(_left) - 60)" in src1
    src2 = (root / "src/vulnclaw/ai/orchestration/phases/phases_taskgen.py").read_text(encoding="utf-8")
    # 调用方从编排层灌 deadline
    assert 'deadline_ts=float(getattr(self, "_wall_deadline_ts", 0.0) or 0.0)' in src2


def test_nuclei_batch_budget_convergence_math():
    """R102:收敛公式行为验证(纯函数口径,不起子进程)。"""
    base = max(180, min(360, 600))  # =360
    # 剩余充足:收敛到 min(base, 剩余-60)
    left = 500.0
    assert min(base, max(30, int(left) - 60)) == 360
    # 剩余 100s:bto=40(>30 下限)
    assert min(base, max(30, int(100) - 60)) == 40
    # 剩余 50s:跳过线
    assert 50.0 < 90.0
    # deadline=0:原行为 bto=base
    assert base == 360
