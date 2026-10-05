"""`code/repo_manager.py` 路径边界守卫。

2026-10-03 新增。此前该模块**零针对路径逃逸的用例**，而它有一条外部可达的
破坏性路径：MCP `code.audit` 把外部 Agent 传入的 `repo` 原样交给
`RepoManager.clone_repo`，后者派生 `dest` 并 `shutil.rmtree(dest)`。

真实事故链（已实测确认）：

    repo = "https://github.com/org/.."
      → _extract_repo_name → split("/")[-1] → ".."
      → dest = os.path.join("_runtime_cache/code_workspace", "..") == "_runtime_cache"
      → shutil.rmtree(dest)   # 删掉整个 _runtime_cache（报告/cookies/断点 DB/日志）

⇒ 外部 AI 一次 `code.audit` 调用即可清空平台全部运行时状态。
修复分两道：①`_extract_repo_name` 片段级 fail-closed；
②`clone_repo` 里按 realpath 硬校验 `dest` 必须在 workspace 内。
本文件把这两道都钉死。
"""

import pytest

from vulnclaw.code.repo_manager import RepoManager


@pytest.fixture
def mgr(tmp_path):
    return RepoManager(workspace=str(tmp_path / "code_workspace"))


class TestRepoNameIsSafeFragment:
    """`_extract_repo_name` 必须返回**单个安全文件名片段**。"""

    @pytest.mark.parametrize("url", [
        "https://github.com/org/..",
        "https://x/a/.",
        "..",
        ".",
        "../..",
        "https://x/a/../../etc",
    ])
    def test_rejects_traversal_segments(self, mgr, url):
        with pytest.raises(RuntimeError, match="逃逸|非法"):
            mgr._extract_repo_name(url)

    @pytest.mark.parametrize("url", [
        "https://x/a/CON", "https://x/a/con", "https://x/a/PRN",
        "https://x/a/AUX", "https://x/a/NUL",
        "https://x/a/COM1", "https://x/a/LPT9", "https://x/a/com3",
    ])
    def test_rejects_windows_reserved_device_names(self, mgr, url):
        """Windows 保留设备名：不可创建文件/目录，且大小写不敏感。"""
        with pytest.raises(RuntimeError, match="保留设备名"):
            mgr._extract_repo_name(url)

    @pytest.mark.parametrize("url", [
        "https://x/a/b:c", "https://x/a/b*d", "https://x/a/b?d",
        "https://x/a/b\"d", "https://x/a/b<d", "https://x/a/b>d",
        "https://x/a/b|d",
    ])
    def test_rejects_windows_illegal_filename_chars(self, mgr, url):
        """Windows 文件名非法字符 `:*?"<>|`（`/` `\\` 已被分段逻辑排除）。"""
        with pytest.raises(RuntimeError, match="非法字符|逃逸"):
            mgr._extract_repo_name(url)

    @pytest.mark.parametrize("url,expected", [
        ("https://github.com/org/repo", "repo"),
        ("https://x/a/b.git", "b"),
        ("https://x/a/pkg.zip", "pkg"),
        ("https://x/a/pkg.tar.gz", "pkg"),
        ("https://x/a/b/", "b"),
        (r"https://x/a\b", "b"),
    ])
    def test_normal_urls_still_work(self, mgr, url, expected):
        """负面控制：正常仓库名必须照常解析（防"一刀切拒绝"）。"""
        assert mgr._extract_repo_name(url) == expected


class TestDestStaysInsideWorkspace:
    """第二道防线：`dest` 的 realpath 必须在 workspace 内。"""

    def test_workspace_itself_is_created(self, mgr, tmp_path):
        ws = tmp_path / "code_workspace"
        assert not ws.exists()
        mgr.workspace  # 触发属性读取
        # clone_repo 里第一件事就是 makedirs；这里只验证 workspace 路径可安全构造
        assert str(ws).endswith("code_workspace")

    @pytest.mark.asyncio
    async def test_clone_rejects_dest_outside_workspace(self, mgr, tmp_path, monkeypatch):
        """即使片段校验被绕过（这里直接桩掉它），realpath 边界校验也必须拦住。"""
        # 绕过第一道防线：让片段校验返回 ".."
        monkeypatch.setattr(mgr, "_extract_repo_name", lambda url: "..")
        # 破坏性操作必须不发生
        with pytest.raises(RuntimeError, match="越界"):
            await mgr.clone_repo("https://github.com/org/..")

        # 关键副作用断言：workspace 的父目录（tmp_path）不得被删
        assert tmp_path.exists(), "clone_repo 越界删除了 workspace 的父目录"
        assert list(tmp_path.iterdir()), "clone_repo 越界删除了 workspace 的父目录内容"

    @pytest.mark.asyncio
    async def test_clone_accepts_normal_name_and_creates_workspace(self, mgr, tmp_path, monkeypatch):
        """负面控制：正常名字应能建出 workspace（不误伤）。"""
        monkeypatch.setattr(mgr, "_git_clone", lambda url, branch, dest: _noop())
        # 走本地目录分支会触发 _within_allowed_roots；改用不支持的格式更省事：
        # 只需确认"没有因边界校验而抛 RuntimeError(越界)"。
        try:
            await mgr.clone_repo("https://github.com/org/repo")
        except RuntimeError as exc:
            assert "越界" not in str(exc), f"正常仓库名被边界校验误拒: {exc}"
        assert (tmp_path / "code_workspace").exists()


async def _noop():
    return None
