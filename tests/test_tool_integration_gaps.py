# -*- coding: utf-8 -*-
"""工具集成缺口修复测试（2026-09-17）。

背景（逐条实测的结论）
--------------------
外部方案称本项目"只用了 sqlmap 30% / Nuclei 50% / Burp 40%"。逐条核实后：
- **8 条论断正确**（未传 tamper/dbms/technique/prefix/suffix、未传 `-w`/`-headless`、
  无 BCheck/Session/LiveAudit、`check_waf` 无调用者等）；
- **1 条明确错误**：方案称"无 workflows 目录"，实测**本地已有 207 个** workflow；
- **并发现一处闸门盲区**：`--file-read` / `--sql-query` **不在**危险参数黑名单里。

本轮修复：WAF→tamper 选型（激活死代码 `check_waf`）、dbms 指纹透传、
Nuclei `-w` 接线、补齐闸门黑名单。

本测试钉死四条不变量
------------------
1. **tamper 只选本地真实存在的脚本** —— 名字写错会让 sqlmap 直接失败退出，
   那会把"想增强检测"变成"检测直接没了"（比不加更糟）；
2. **tamper 只用纯语法混淆类**（不含 RCE / 文件读写 / 堆叠注入类脚本）；
3. **workflow 只在明确命中时才选**（workflow 会串多个模板，不能给每个目标都跑全链）；
4. **闸门黑名单覆盖读/写两侧** —— `--file-read`（读凭据）与 `--file-write`（落文件）
   危害同级，此前只挡了后者。
"""
from pathlib import Path

import pytest

from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper
from vulnclaw.modules.vuln_scanner.cve_nuclei import pick_workflow


def _repo_root_marker(rel: str) -> "Path | None":
    """从测试文件向上找含指定相对路径的仓库根；**找不到返回 None**。

    ⚠️ 2026-09-30 修：原实现找不到时返回 `Path("")`，而 `str(Path("")) == "."` 是**真值**
    ⇒ 下面 `if not str(root): pytest.skip(...)` 永不触发 ⇒ 模板未安装时拿 `.`（当前工作目录）
    去 glob，恒得 0 个文件 ⇒ 误报"workflow 数量异常偏少"。改 None 哨兵后语义与注释一致：
    **本地没有该数据就跳过，而不是判红**（跳过才是事实，判红会掩盖真实缺失原因）。
    """
    for base in Path(__file__).resolve().parents:
        if (base / rel).exists():
            return base
    return None


class TestTamperSelection:
    """WAF → tamper 选型（激活此前从未被调用的 `check_waf`）。"""

    def test_tamper_dir_exists_and_has_scripts(self):
        d = SQLMapWrapper.tamper_dir()
        if not d:
            pytest.skip("本地无 sqlmap tamper 目录（第三方工具未就位）")
        avail = SQLMapWrapper.available_tampers()
        assert len(avail) > 10, f"tamper 脚本数异常偏少: {len(avail)}"
        assert "__init__" not in avail, "__init__ 不应被当成 tamper 脚本"

    def test_pick_returns_only_locally_existing_names(self):
        """核心：只返回本地真实存在的脚本名（防名字写错导致 sqlmap 失败退出）。"""
        avail = set(SQLMapWrapper.available_tampers())
        if not avail:
            pytest.skip("无 tamper 目录")
        for waf in ("cloudflare", "safedog", "", "unknown-waf"):
            for name in SQLMapWrapper.pick_tampers(waf):
                assert name in avail, f"选出的 {name} 本地不存在（会让 sqlmap 直接失败）"

    def test_cloudflare_mapping(self):
        if not SQLMapWrapper.available_tampers():
            pytest.skip("无 tamper 目录")
        picked = SQLMapWrapper.pick_tampers("cloudflare")
        assert "space2comment" in picked, "cloudflare 应至少含 space2comment"

    def test_unknown_waf_uses_conservative_default(self):
        if not SQLMapWrapper.available_tampers():
            pytest.skip("无 tamper 目录")
        assert SQLMapWrapper.pick_tampers("") == ["space2comment", "randomcase"]

    def test_no_rce_style_tamper_is_ever_selected(self):
        """安全边界：只选语法混淆类，不得选到 RCE / 堆叠注入类脚本。"""
        banned = ("os_shell", "shell", "udf", "stack", "exec", "file")
        for waf in SQLMapWrapper._WAF_TAMPER_MAP:
            for name in SQLMapWrapper.pick_tampers(waf):
                low = name.lower()
                assert not any(b in low for b in banned), f"选出疑似危险 tamper: {name}"

    def test_map_entries_are_verbatim_strings(self):
        """映射表只写脚本名（不带 .py 后缀），与 available_tampers 的口径一致。"""
        for names in SQLMapWrapper._WAF_TAMPER_MAP.values():
            for n in names:
                assert not n.endswith(".py"), f"{n} 不应带 .py 后缀"


class TestWorkflowSelection:
    """Nuclei workflow（本地 207 个，此前从未接线 `-w`）。"""

    def test_workflow_dir_has_files(self):
        root = _repo_root_marker("thirdparty/nuclei-templates/workflows")
        if root is None:
            pytest.skip("本地无 nuclei-templates/workflows")
        d = root / "thirdparty" / "nuclei-templates" / "workflows"
        assert len(list(d.glob("*.yaml"))) > 50, "workflow 数量异常偏少"

    def test_pick_hits_a_real_file(self):
        root = _repo_root_marker("thirdparty/nuclei-templates/workflows")
        if root is None:
            pytest.skip("本地无 workflows")
        d = root / "thirdparty" / "nuclei-templates" / "workflows"
        samples = sorted(p.name for p in d.glob("*-workflow.yaml"))
        if not samples:
            pytest.skip("无 *-workflow.yaml 命名样式的文件")
        key = samples[0][: -len("-workflow.yaml")]
        got = pick_workflow([key])
        assert got and got.endswith(samples[0]), f"技术栈 {key} 未命中 {samples[0]}"

    def test_pick_returns_empty_when_no_match(self):
        """无匹配必须返回空串（调用方据此退回单模板路径，零行为变化）。"""
        assert pick_workflow(["definitely-not-a-real-tech-xyz"]) == ""
        assert pick_workflow([]) == ""
        assert pick_workflow(None) == ""

    def test_run_nuclei_async_has_workflow_wiring(self):
        """结构化验证：`run_nuclei_async` 真的会把 workflow 拼成 `-w` 参数。

        用 inspect 断言接线存在（防后续重构把 `-w` 分支删掉后静默退回
        "单模板单请求"，而 workflow 能力再次被闲置）。
        """
        import inspect

        from vulnclaw.modules.vuln_scanner import cve_nuclei as cn

        src = inspect.getsource(cn.run_nuclei_async)
        assert "workflow" in src, "run_nuclei_async 未接收 workflow 参数"
        assert '"-w"' in src or "'-w'" in src, "未把 workflow 拼成 -w 参数"
        assert "--workflow" not in src


class TestDangerGuardBlindspots:
    """闸门黑名单：本轮补齐的两个盲区。"""

    def test_file_read_and_sql_query_are_blocked(self):
        from vulnclaw.core.danger_guard import DANGEROUS_TOOL_PARAMS

        sm = tuple(DANGEROUS_TOOL_PARAMS.get("sqlmap", ()))
        # 读侧：--file-read 可读 /etc/shadow、应用配置里的数据库口令、云厂商凭证
        assert "--file-read" in sm, "--file-read 是读凭据通道，必须与 --file-write 同级拦截"
        # 执行任意 SQL（含写操作）
        assert "--sql-query" in sm, "--sql-query 可改数据，不应绕过闸门"
        # 单命令执行（原先只挡了 --os-shell，漏了 --os-cmd）
        assert "--os-cmd" in sm

    def test_original_entries_not_lost(self):
        """回归：原有黑名单项不得因补充而丢失。"""
        from vulnclaw.core.danger_guard import DANGEROUS_TOOL_PARAMS

        sm = tuple(DANGEROUS_TOOL_PARAMS.get("sqlmap", ()))
        for p in ("--os-shell", "--os-pwn", "--priv-esc", "--file-write", "--file-dest"):
            assert p in sm, f"原有拦截项 {p} 丢失"

    def test_ai_tools_blacklist_still_present(self):
        """第二份黑名单（`ai/tools.py` 的 sqlmap 工具定义）也应仍在位。

        用**源码结构断言**而非属性名断言：工具对象的属性名属实现细节
        （本轮实测其内部是位置元组 `(name, desc, builder, level, timeout, blocked)`），
        但"sqlmap 工具仍声明了危险参数黑名单"是**能力契约**，不应被重构悄悄删掉。
        """
        import inspect

        from vulnclaw.ai import tools as ai_tools

        src = inspect.getsource(ai_tools)
        assert "sqlmap" in src, "ai/tools 中找不到 sqlmap 工具定义"
        for p in ("--os-shell", "--os-pwn", "--priv-esc", "--file-write", "--file-dest"):
            assert p in src, f"ai/tools 的 sqlmap 危险参数黑名单缺少 {p}"


class TestDbmsInference:
    """recon 指纹 → sqlmap `--dbms`（原先从不传指纹）。"""

    def test_common_dbms(self):
        from vulnclaw.ai.orchestration.phases.phases_executor import _dbms_from_tech

        assert _dbms_from_tech(["MySQL 8.0.32"]) == "mysql"
        assert _dbms_from_tech(["mariadb"]) == "mysql"
        assert _dbms_from_tech(["PostgreSQL 14"]) == "postgresql"
        assert _dbms_from_tech(["Microsoft SQL Server"]) == "mssql"
        assert _dbms_from_tech(["Oracle Database"]) == "oracle"
        assert _dbms_from_tech(["SQLite"]) == "sqlite"

    def test_non_sql_and_unknown_return_empty(self):
        """非 SQL 数据（MongoDB）与识别不出时返回空串 —— 不能给 sqlmap 传错方言。"""
        from vulnclaw.ai.orchestration.phases.phases_executor import _dbms_from_tech

        assert _dbms_from_tech(["MongoDB"]) == ""
        assert _dbms_from_tech(["nginx", "PHP"]) == ""
        assert _dbms_from_tech([]) == ""
        assert _dbms_from_tech(None) == ""
