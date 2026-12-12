# -*- coding: utf-8 -*-
"""P1-3 能力链接线测试：sqli_deep(sqlmap) / xss_deep(dalfox) / secret_scan(gitleaks)。

验收（任务 P1-3）：
  1. 注册后 dispatch 能路由到 handler（mock 工具层，零外连、零真实扫描）；
  2. 工具不可用时 handler 返回结构化 not_available（比假接线诚实）；
  3. 注册调用点计数断言（recon.py 生产 register_handler 调用点新增 3 条）。

handler 契约：只调既有工具运行函数（SQLMapWrapper.confirm / run_tool），
不新写业务逻辑；sqlmap 必须经 deepsec.sqlmap_wrapper（危险参数黑名单 + 合规闸门）。
"""
from __future__ import annotations

import asyncio
import json
import os
import pathlib
import subprocess
import sys

_REPO = pathlib.Path(__file__).resolve().parents[1]
_SRC = str(_REPO / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)


# ==========================================================================
# 1. 注册计数断言（生产调用点，不是测试探针）
# ==========================================================================
def test_recon_registers_three_capability_handlers():
    """recon.py 必须新增三条生产 register_handler 调用（sqli_deep/xss_deep/secret_scan）。"""
    src = (_REPO / "src" / "vulnclaw" / "modules" / "recon.py").read_text(encoding="utf-8")
    for snippet in (
        'register_handler("sqli_deep", "sqlmap", _sqli_deep_handler)',
        'register_handler("xss_deep", "dalfox", _xss_deep_handler)',
        'register_handler("secret_scan", "gitleaks", _secret_scan_handler)',
    ):
        assert snippet in src, f"缺少生产注册调用: {snippet}"
    # 总计数：liveness(1) + port_scan(1, 循环体) + 新增(3) >= 5
    assert src.count("register_handler(") >= 5


# ==========================================================================
# 2. 纯净子进程路由：生产代码真实登记（不加载任何测试模块）
# ==========================================================================
def test_pristine_process_wires_new_capabilities():
    """纯净子进程 import recon 后，三条能力必须拿到 handler。"""
    code = (
        "import vulnclaw.modules.recon\n"
        "from vulnclaw.core.capability_dispatch import registered_handlers\n"
        "print(registered_handlers('sqli_deep'))\n"
        "print(registered_handlers('xss_deep'))\n"
        "print(registered_handlers('secret_scan'))\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([_SRC, env.get("PYTHONPATH", "")]).strip(os.pathsep)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, cwd=str(_REPO), env=env, timeout=180,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
    stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
    assert proc.returncode == 0, f"纯净子进程失败 rc={proc.returncode}: {stderr[-500:]}"
    lines = [ln.strip() for ln in stdout.splitlines() if ln.startswith("[")]
    assert len(lines) >= 3, f"输出异常: {stdout!r}"
    assert "sqlmap" in lines[0], lines[0]
    assert "dalfox" in lines[1], lines[1]
    assert "gitleaks" in lines[2], lines[2]


# ==========================================================================
# 3. not_available 结构化返回（工具缺席时如实汇报，不假接线）
# ==========================================================================
def test_sqli_deep_not_available_is_structured(monkeypatch):
    import vulnclaw.modules.recon as recon
    from vulnclaw.core import tool_registry as tr

    monkeypatch.setattr(tr, "tool_available", lambda _name: False)
    out = asyncio.run(recon._sqli_deep_handler(url="http://fixture.local/a?id=1", param="id"))
    assert out == {"status": "not_available", "tool": "sqlmap", "capability": "sqli_deep"}


def test_xss_deep_not_available_is_structured(monkeypatch):
    import vulnclaw.modules.recon as recon
    from vulnclaw.core import tool_registry as tr

    monkeypatch.setattr(tr, "tool_available", lambda _name: False)
    out = asyncio.run(recon._xss_deep_handler(url="http://fixture.local/?q=1"))
    assert out == {"status": "not_available", "tool": "dalfox", "capability": "xss_deep"}


def test_secret_scan_not_available_reports_fallbacks_honestly(monkeypatch):
    import vulnclaw.modules.recon as recon
    from vulnclaw.core import tool_registry as tr

    monkeypatch.setattr(tr, "tool_available", lambda _name: False)
    out = asyncio.run(recon._secret_scan_handler(source_path="C:/nonexistent/fixture.js"))
    assert out["status"] == "not_available"
    assert out["tool"] == "gitleaks"
    assert out["fallbacks_declared"] == ["trivy", "trufflehog"]
    assert out["note"].strip(), "必须说明为何不猜旗标接线（治目 secret_scan 纪律）"


# ==========================================================================
# 4. mock 工具层路由：handler 调既有运行函数（零外连）
# ==========================================================================
def test_sqli_deep_routes_to_sqlmap_wrapper(monkeypatch):
    import vulnclaw.modules.recon as recon
    from vulnclaw.core import tool_registry as tr
    from vulnclaw.deepsec import sqlmap_wrapper as sw

    monkeypatch.setattr(tr, "tool_available", lambda _name: True)
    seen: dict = {}
    cleaned: list = []
    real_cleanup = sw.SQLMapWrapper.cleanup

    async def fake_confirm(self, url, parameter, data=None, method="GET",
                           level=2, risk=1, timeout=120):
        seen["url"] = url
        seen["param"] = parameter
        return {"confirmed": True, "parameter": parameter, "evidence": "fixture"}

    def spy_cleanup(self):
        cleaned.append(True)
        real_cleanup(self)

    monkeypatch.setattr(sw.SQLMapWrapper, "confirm", fake_confirm)
    monkeypatch.setattr(sw.SQLMapWrapper, "cleanup", spy_cleanup)
    out = asyncio.run(recon._sqli_deep_handler(url="http://fixture.local/a?id=1", param="id"))
    assert out["confirmed"] is True
    assert seen["param"] == "id" and "fixture.local" in seen["url"]
    # cleanup 幂等（_cleaned 守卫）+ __del__ 兜底会再调一次：断言「至少清理一次」
    assert len(cleaned) >= 1, "SQLMapWrapper.cleanup 必须被调用（临时目录清理闭环）"


def test_xss_deep_routes_through_run_tool(monkeypatch):
    import vulnclaw.modules.recon as recon
    from vulnclaw.core import tool_registry as tr

    monkeypatch.setattr(tr, "tool_available", lambda _name: True)
    seen: dict = {}

    async def fake_run_tool(name, args=None, timeout=None, **kw):
        seen["name"] = name
        seen["args"] = list(args or [])
        seen["timeout"] = timeout
        return {"stdout": json.dumps({"vulnerabilities": [{"pocType": "inJs-reflected"}]}),
                "returncode": 1, "success": True}

    monkeypatch.setattr(tr, "run_tool", fake_run_tool)
    out = asyncio.run(recon._xss_deep_handler(url="http://fixture.local/?q=1"))
    assert seen["name"] == "dalfox"
    assert "http://fixture.local/?q=1" in seen["args"]
    assert "--silence" in seen["args"] and "--format" in seen["args"], seen["args"]
    assert out["parsed"]["vulnerabilities"][0]["pocType"] == "inJs-reflected"


def test_secret_scan_routes_gitleaks_and_cleans_temp(monkeypatch, tmp_path):
    import vulnclaw.modules.recon as recon
    from vulnclaw.core import tool_registry as tr

    monkeypatch.setattr(tr, "tool_available", lambda _name: True)
    src_file = tmp_path / "fixture.js"
    src_file.write_text('api_key = "AKIAFIXTURE123"', encoding="utf-8")
    seen: dict = {}

    async def fake_run_tool(name, args=None, timeout=None, **kw):
        seen["name"] = name
        seen["args"] = list(args or [])
        out_path = seen["args"][seen["args"].index("-r") + 1]
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump([{"RuleID": "aws-key", "Secret": "AKIAFIXTURE123"}], fh)
        return {"returncode": 0, "success": True}

    monkeypatch.setattr(tr, "run_tool", fake_run_tool)
    out = asyncio.run(recon._secret_scan_handler(source_path=str(src_file)))
    assert seen["name"] == "gitleaks"
    assert str(src_file) in seen["args"]
    assert out["secrets"][0]["RuleID"] == "aws-key"
    assert not os.path.exists(seen["args"][seen["args"].index("-r") + 1]), "临时输出文件必须被清理"


# ==========================================================================
# 5. dispatch 端到端：注册后能经能力派发层路由到 handler
# ==========================================================================
def test_dispatch_routes_sqli_deep_to_handler(monkeypatch):
    from vulnclaw.core import capability_dispatch as cd
    from vulnclaw.core import tool_governance as tg
    from vulnclaw.core import tool_registry as tr
    from vulnclaw.deepsec import sqlmap_wrapper as sw
    import vulnclaw.modules.recon  # noqa: F401 - 让生产注册生效

    class _FakeGov:
        def resolve_capability(self, _cap):
            return [{"tool": "sqlmap", "usable": True}]

    monkeypatch.setattr(tg, "get_governance", lambda: _FakeGov())
    monkeypatch.setattr(tr, "tool_available", lambda _name: True)
    real_cleanup = sw.SQLMapWrapper.cleanup

    async def fake_confirm(self, url, parameter, data=None, method="GET",
                           level=2, risk=1, timeout=120):
        return {"confirmed": True, "parameter": parameter, "evidence": "fixture"}

    def spy_cleanup(self):
        real_cleanup(self)

    monkeypatch.setattr(sw.SQLMapWrapper, "confirm", fake_confirm)
    monkeypatch.setattr(sw.SQLMapWrapper, "cleanup", spy_cleanup)

    outcome = asyncio.run(
        cd.dispatch("sqli_deep", url="http://fixture.local/a?id=1", param="id"))
    assert bool(outcome), outcome.trace
    assert outcome.tool == "sqlmap"
    assert outcome.value["confirmed"] is True
