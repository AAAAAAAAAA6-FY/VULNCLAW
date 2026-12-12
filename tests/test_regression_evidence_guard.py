# -*- coding: utf-8 -*-
"""守卫：回归验收凭证必须可事后复核（2026-10-07 事故防复发）。

## 事故背景

`_runtime_cache` **根目录**散落文件（含 `regression_*.xml`）在冷却
`RUNTIME_JUNK_MAX_AGE_H`（默认 2h）后，被 `core/utils.py` 的过程文件归档
收进 `_runtime_cache/misc_archive.zip` 并**删除源文件**；该 zip 在 `.gitignore` 内
⇒ 任何「零失败」声明事后都不可复核。

实证：`_runtime_cache/misc_archive.zip` 内实测含 4 个被收走的 junitxml
（regression_20261007.xml / regression_final_20261007.xml /
  regression_confirm_20261007.xml / regression_wb_20261007.xml）。

详见 `docs/records/incidents/2026-10-07-regression-evidence-recycled.md`。

## 本守卫守什么

1. **归档规则的事实契约**：只扫 `_runtime_cache` **根目录**，子目录不在范围
   （⇒凭证写子目录才安全。这是"侥幸安全"，所以必须锁住，否则有人改成递归就完了）
2. **凭证摘要必须入 git**：`docs/reports/REGRESSION_CREDENTIAL_*.md` 存在且非空
3. **摘要格式完整**：含 tests/failures/errors/skipped 计数与 sha256
   ——防止以后有人手写一个没有 sha256 的 md 冒充凭证
"""
from __future__ import annotations

import ast
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_UTILS = ROOT / "src" / "vulnclaw" / "core" / "utils.py"
CRED_GLOB = "REGRESSION_CREDENTIAL_*.md"
CRED_DIR = ROOT / "docs" / "reports"
# 这些是验收辅助脚本自身，必须引用被查的字面量才能守住它（与
# tests/test_profile_and_recon_budget.py 的 _SELF 白名单同一理由）
_SELF = {"scripts/regression_credential.py", "tests/test_regression_evidence_guard.py"}


def _tracked_cred_files() -> list:
    """已入 git 的凭证摘要（只看 git 追踪的，避免被本地未提交文件误导）。"""
    try:
        out = subprocess.run(["git", "ls-files", "docs/reports/"],
                                 stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
                             cwd=str(ROOT), capture_output=True, text=True, check=True).stdout
    except Exception:  # noqa: BLE001 - [default_val] 无报告即空列表
        return []
    return [f for f in out.splitlines() if pathlib.Path(f).name.startswith("REGRESSION_CREDENTIAL_")]


class TestArchiverScope:
    """锁住「归档只扫根目录」这个事实契约。"""

    def test_root_junk_scan_is_not_recursive(self):
        """根目录杂项归档必须用**非递归** glob 扫根目录。

        若有人改成 `recursive=True` / `**/*`，则 `_runtime_cache` 下**子目录**
        （如 `verify/`）的验收凭证也会被 zip 走 ⇒ 本守卫的存在前提被破坏。
        """
        tree = ast.parse(SRC_UTILS.read_text(encoding="utf-8"))

        target = None
        for node in ast.walk(tree):
            # 真实函数名是 `compact_runtime_artifacts`（utils.py:1568），
            # 不是 `_cleanup_process_files`——别凭记忆写函数名，锚点要查。
            if isinstance(node, ast.FunctionDef) and node.name == "compact_runtime_artifacts":
                target = node
                break
        assert target is not None, "找不到 compact_runtime_artifacts"

        # 找 "根目录杂项" 那段：glob(base, "*") 且排除 misc_archive.zip
        found_nonrecursive = False
        for node in ast.walk(target):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute) or node.func.attr != "glob":
                continue
            if not node.args or not isinstance(node.args[0], ast.Call):
                continue
            #结构化判定 `os.path.join(base, "*")`：
            #   join 的第 1 参= Name('base')，第 2 参 = Constant("*")
            #⛔ 不要用 `'os.path.join(base, "*")' in ast.unparse(...)` —— 源码写的是
            #    **单引号** `'*'`，unparse 也保留单引号，双引号匹配必然命中 0。
            #    本项目已因此连续误判「守卫有洞」，此处一律走 AST 结构。
            join_call = node.args[0]
            if not (isinstance(join_call.func, ast.Attribute)
                    and join_call.func.attr == "join"
                    and len(join_call.args) == 2):
                continue
            base_arg, pat_arg = join_call.args
            if not (isinstance(base_arg, ast.Name) and base_arg.id == "base"):
                continue
            if not (isinstance(pat_arg, ast.Constant) and pat_arg.value == "*"):
                continue

            # 关键：不得有 recursive=True
            kw = {k.arg: ast.unparse(k.value) for k in node.keywords}
            assert kw.get("recursive") in (None, "False"), (
                f"根目录杂项扫描改成了递归（recursive={kw.get('recursive')}）—— "
                f"子目录里的验收凭证会被 zip 走，"
                f"见 docs/records/incidents/2026-10-07-regression-evidence-recycled.md"
            )
            found_nonrecursive = True
        assert found_nonrecursive, (
            "找不到「非递归扫根目录」的 glob(os.path.join(base, '*')) 调用——"
            "根目录杂项归档规则被改动，请确认是否仍只处理根目录散落文件"
        )

    def test_root_junk_glob_actually_uses_star_pattern(self):
        """锚点自检：上面那条守卫依赖 `os.path.join(base, '*')` 这个 AST 形态。

        本项目反复踩过"锚点命中 0 却当成守卫有洞"的坑（heredoc 吞 `\\n`、
        锚点只覆盖待删单元首行、锚点命中第一处相同形态、引号写法不一致）。
        ⇒ 这里单独断言该形态**确实存在**，否则上一条守卫可能因锚点失效而恒绿。
        """
        tree = ast.parse(SRC_UTILS.read_text(encoding="utf-8"))
        hit = 0
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "glob"
                    and node.args and isinstance(node.args[0], ast.Call)):
                continue
            j = node.args[0]
            if not (isinstance(j.func, ast.Attribute) and j.func.attr == "join"
                    and len(j.args) == 2):
                continue
            if (isinstance(j.args[0], ast.Name) and j.args[0].id == "base"
                    and isinstance(j.args[1], ast.Constant) and j.args[1].value == "*"):
                hit += 1
        assert hit >= 1, (
            "源码里找不到 `glob(os.path.join(base, '*'))` 这个 AST 形态 —— "
            "test_root_junk_scan_is_not_recursive 的锚点已失效，"
            "该守卫可能恒绿。请先确认真实写法再改守卫。"
        )

    def test_runtime_cache_is_gitignored(self):
        """`_runtime_cache/` 必须在 .gitignore 内。

        这正是"凭证会消失"的第二重原因：即使没被回收，它也不入库。
        守卫这条是为了确保**摘要**（docs/reports/）才是入 git 的那一份。
        """
        gi = (ROOT / ".gitignore").read_text(encoding="utf-8")
        assert re.search(r"^_runtime_cache/", gi, re.M), (
            "`.gitignore` 里没有 `_runtime_cache/` —— "
            "若它将来被提交，过程文件（含误存的验收 xml）会污染仓库"
        )


class TestCredentialCommitted:
    """验收凭证摘要必须入 git 且格式完整。"""

    def test_at_least_one_credential_committed(self):
        files = _tracked_cred_files()
        assert files, (
            "docs/reports/ 下没有任何**已入 git** 的回归验收凭证摘要。\n"
            "⇒ 回归结论不可事后复核（这正是 2026-10-07 事故的根因）。\n"
            "跑 `python scripts/regression_credential.py --label \"...\"` 生成。"
        )

    def test_credential_contains_counts_and_sha256(self):
        files = _tracked_cred_files()
        assert files, "没有已入 git 的凭证摘要（见 test_at_least_one_credential_committed）"

        for rel in files:
            text = (ROOT / rel).read_text(encoding="utf-8")
            where = rel
            for need, why in (
                ("| tests |", "缺 tests 计数"),
                ("| failures |", "缺 failures 计数"),
                ("| errors |", "缺 errors 计数"),
                ("sha256", "缺 junitxml 的 sha256（否则无法判断 xml 是否被换过）"),
                ("junitxml", "未指明 junitxml 原件位置"),
            ):
                assert need in text, f"{where} 凭证格式不完整：{why}"

    def test_sha256_is_wellformed(self):
        """sha256 必须是 64 位十六进制——防止手写一个假的糊弄过去。"""
        pat = re.compile(r"\b([0-9a-f]{64})\b")
        for rel in _tracked_cred_files():
            text = (ROOT / rel).read_text(encoding="utf-8")
            assert pat.search(text), (
                f"{rel} 里没有合法的 64 位十六进制 sha256 —— "
                f"凭证必须能让人事后核对 xml 是否被替换"
            )


class TestCredentialToolExists:
    """生成凭证的工具必须在，且默认落点是**子目录**（不是会被回收的根目录）。"""

    def test_tool_exists_and_runnable(self):
        p = ROOT / "scripts" / "regression_credential.py"
        assert p.exists(), "scripts/regression_credential.py 不存在"

    def test_default_out_is_subdirectory(self):
        """默认输出路径必须在 `_runtime_cache` 的**子目录**下。"""
        text = (ROOT / "scripts" / "regression_credential.py").read_text(encoding="utf-8")
        assert '"verify"' in text or "'verify'" in text, (
            "凭证工具的默认 junitxml 落点应带子目录（如 verify/）—— "
            "写在 _runtime_cache 根目录会被过程文件归档 zip 走"
        )

    def test_incident_doc_exists(self):
        p = (ROOT / "docs" / "records" / "incidents"
             / "2026-10-07-regression-evidence-recycled.md")
        assert p.exists(), (
            "事故档案缺失——机制不写下来就会被重新踩："
            "下一个人看到 xml 消失会以为是「从没生成过」"
        )

    def test_archiver_table_still_documents_root_junk_to_misc_zip(self):
        """归档表里「根目录杂项 → misc_archive.zip」这一行必须还在。

        这行 docstring 是**机制的唯一就地说明**（事故档案在 docs/，
        读代码的人不一定去翻）。变异验证 M2 删掉它时本守卫一度 SURVIVED
        ⇒ 说明只靠"档案存在"这条挡不住，必须就地断言。
        对应批次 1 的 M9（元态删披露短语 SURVIVED）。

        ⚠️ 判据必须**限定在归档表区块内**，不能全文件搜「根目录杂项」——
        `utils.py:2051` 的实现段注释里也写着「根目录杂项（…）→ misc_archive.zip」，
        全文件搜会被它兜住 ⇒ 删掉归档表那行仍然全绿（M2 SURVIVED 的根因，
        与批次 1 的 M7/M8/M9「块级判定被块外兄弟语句兜住」同族）。
        """
        text = SRC_UTILS.read_text(encoding="utf-8")
        assert "misc_archive.zip" in text, (
            "`compact_runtime_artifacts` 的归档表里已找不到 misc_archive.zip —— "
            "根目录杂项的去向说明被删了。参见 "
            "docs/records/incidents/2026-10-07-regression-evidence-recycled.md"
        )

        # 取归档表区块：从「合并表」标题起，到第一个空行为止（含表头/分隔线/数据行）
        start = text.find("合并表（冷文件")
        assert start != -1, "找不到归档表标题「合并表（冷文件」—— 结构变了，需重新定位"
        rest = text[start:]
        end = re.search(r"\n[ \t]*\n", rest)
        table = rest[:end.start()] if end else rest

        assert re.search(r"根目录杂项[^\n|]*\|[^\n]*misc_archive\.zip", table), (
            "归档表里已找不到「根目录杂项 … misc_archive.zip」这一行 —— "
            "根目录散落文件（含误放的验收 xml）会被 zip 走，这条规则必须留在代码里可见"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
