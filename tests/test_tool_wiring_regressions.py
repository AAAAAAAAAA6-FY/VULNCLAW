# -*- coding: utf-8 -*-
"""工具接线回归测试：锁住"已声明能力实际全程空转"这一类缺陷。

背景（全部为实测踩到的真 bug，非假设）：
  · param_discovery 能力在治理目录声明了 candidates: [arjun]，但 arjun **从未执行过**，
    由以下 5 处缺陷串联造成：
      1. run_arjun 门禁用 shutil.which("arjun")：arjun 在 thirdparty/arjun/ 下、不在
         系统 PATH，判定恒为 False，函数第一行就返回空列表；
      2. 调用参数传 --timeout：arjun 的 HTTP 超时是 -T，不存在该长选项，argparse 直接拒绝；
      3. tools.yaml 的 default_args 写了 --silent：同样不存在（静默是 -q），且
         default_args 会被前置拼接到每次调用；
      4. run_tool 用 config["executable"]（"arjun.exe"）解析路径：裸文件名查不到
         thirdparty/arjun/arjun.exe，报 "未找到工具"；
      5. 结果 JSON 的真实键是 params，旧解析只认 "parameters"，即使扫出结果也被丢弃。
  · discover_auto_tools 递归 rglob 会把第三方自带内部二进制（如 JDK 的
    java/javac/jdb/keytool/klist/ktab/rmiregistry…、OneForAll 的 massdns）登记成
    受管工具，污染 Agent 的工具清单。
"""
import json
import os
import re  # 2026-10-15：`.env` / 白名单的配置层断言需要（见 test_intentionally_denied_*）

import pytest

from vulnclaw.core import tool_registry
from vulnclaw.modules.vuln_scanner import cve_nuclei

#: 已知「有意禁用」的工具 → 理由。**必须与 `.env` 的 `TOOL_DENYLIST` 精确同集**，
#: 由 `test_intentionally_denied_matches_env_exactly` 机械锁死。
#: 本表是 `tests/test_env_selfcheck.py::INTENTIONALLY_DENIED` 的镜像（那里是权威，
#: 负责校验 `.env.example` 写了「为什么」）；此处复制一份是为了让**工具接线**守卫
#: 也能独立发现"集合悄悄变了"（两个文件各自跑时都能拦）。
#: 2026-10-16 复核：2 项 → 1 项。interactsh-client **移出本表**（与 `.env` 精确同集），
#: 理由链与处置见权威表 tests/test_env_selfcheck.py::INTENTIONALLY_DENIED 上方注释，
#: 摘要：原理由（「服务端不可达」）被实测推翻 → 真根因是本仓 oob_channel.py 的两个 bug
#: （`-ps` 缺布尔旗标 / 回调 kebab-case 未解析）→ 两个 bug 均已修 → 2026-10-16 复测公共
#: oast 服务器确实全部不可达（NXDOMAIN / ConnectionResetError / rc=1 / request_domain()→None）
#: ⇒ 处置为「可执行但当前环境不可达」，**不进** denylist（永久禁用 = 把能跑的工具当不存在）；
#: 空耗有界且自愈（oob_channel.py:531-548 连续失败 2 次 ⇒ 熔断 300s），
#: nuclei 那条事故路径由 NUCLEI_NO_INTERACTSH=1 独立封住。
INTENTIONALLY_DENIED = {}  # 2026-11-10: semgrep 已摘 TOOL_DENYLIST 并经 thirdparty/tools.yaml 接 pysemgrep.exe 恢复启用（空集与 .env 的 TOOL_DENYLIST= 精确同集）


# ============================================================
# 1) arjun 结果解析：真实键名是 params
# ============================================================
def test_extract_arjun_params_real_key():
    """真实 arjun JSON 用 "params" 键（实测 thirdparty/arjun/arjun.exe）。"""
    data = {"http://t/": {"params": ["debug", "user"], "method": "GET"}}
    assert cve_nuclei._extract_arjun_params(data) == ["debug", "user"]


def test_extract_arjun_params_legacy_key():
    """兼容 "parameters" 键（部分版本/包装层）。"""
    data = {"http://t/": {"parameters": ["a"]}}
    assert cve_nuclei._extract_arjun_params(data) == ["a"]


def test_extract_arjun_params_multi_target_and_dedup():
    """多目标结果合并并去重。"""
    data = {
        "http://a/": {"params": ["x", "y"]},
        "http://b/": {"params": ["y", "z"]},
    }
    assert cve_nuclei._extract_arjun_params(data) == ["x", "y", "z"]


def test_extract_arjun_params_tolerates_other_shapes():
    """裸列表 / 无关结构都不应抛异常。"""
    assert cve_nuclei._extract_arjun_params(["p1", "p2"]) == ["p1", "p2"]
    assert cve_nuclei._extract_arjun_params(None) == []
    assert cve_nuclei._extract_arjun_params("not-a-dict") == []
    assert cve_nuclei._extract_arjun_params({"headers": {}}) == []


def test_extract_arjun_params_from_text():
    """stdout 兜底解析 "Parameters found: a, b"。"""
    assert cve_nuclei._extract_arjun_params_from_text(
        "[+] Parameters found: debug, user"
    ) == ["debug", "user"]
    assert cve_nuclei._extract_arjun_params_from_text("no match here") == []


# ============================================================
# 2) run_arjun 必须用 arjun 真实支持的 CLI 旗标
# ============================================================
@pytest.mark.asyncio
async def test_run_arjun_uses_real_cli_flags(monkeypatch):
    """-T / -q / -o 必须出现；--timeout / --silent 绝不允许出现。"""
    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kwargs):
        captured["name"] = name
        captured["args"] = list(args or [])
        captured["timeout"] = timeout
        # 模拟 arjun 把结果写入 -o 指定的文件
        out_path = captured["args"][captured["args"].index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"http://t/": {"params": ["debug"]}}, f)
        return {"success": True, "returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(cve_nuclei, "run_tool", _fake_run_tool)
    monkeypatch.setattr(cve_nuclei, "tool_available", lambda _name: True)

    params = await cve_nuclei.run_arjun("http://t/", timeout=7)

    assert params == ["debug"]
    assert captured["name"] == "arjun"
    assert "-T" in captured["args"]
    assert "7" in captured["args"]
    assert "-q" in captured["args"]
    assert "-o" in captured["args"]
    assert not any(a.startswith("--timeout") for a in captured["args"]), \
        "arjun 不支持 --timeout（应为 -T）"
    assert not any(a.startswith("--silent") for a in captured["args"]), \
        "arjun 不支持 --silent（应为 -q）"


@pytest.mark.asyncio
async def test_run_arjun_skips_when_tool_unavailable(monkeypatch):
    """工具不可用时直接返回空，且不应调用 run_tool。"""
    called = {"n": 0}

    async def _fake_run_tool(*args, **kwargs):  # pragma: no cover - 不应被调用
        called["n"] += 1
        return {"success": True}

    monkeypatch.setattr(cve_nuclei, "run_tool", _fake_run_tool)
    monkeypatch.setattr(cve_nuclei, "tool_available", lambda _name: False)

    assert await cve_nuclei.run_arjun("http://t/") == []
    assert called["n"] == 0


@pytest.mark.asyncio
async def test_run_arjun_cleans_temp_output(monkeypatch):
    """无论成功与否，-o 临时文件都应被清理，不在项目目录留垃圾。"""
    seen = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kwargs):
        seen["out"] = args[list(args).index("-o") + 1]
        return {"success": False, "returncode": 1, "stdout": "", "stderr": "boom"}

    monkeypatch.setattr(cve_nuclei, "run_tool", _fake_run_tool)
    monkeypatch.setattr(cve_nuclei, "tool_available", lambda _name: True)

    assert await cve_nuclei.run_arjun("http://t/") == []
    assert not os.path.exists(seen["out"])


# ============================================================
# 3) 工具路径解析："配置 executable → 注册名" 两段回退
# ============================================================
def test_resolve_configured_tool_falls_back_to_registry_name(monkeypatch):
    """裸可执行名解析失败时，必须回退用注册名再解析一次。"""
    calls = []

    def _fake_resolve(name):
        calls.append(name)
        return "/resolved/" + name if name == "arjun" else None

    monkeypatch.setattr(tool_registry, "resolve_tool_path", _fake_resolve)

    got = tool_registry.resolve_configured_tool("arjun", {"executable": "arjun.exe"})
    assert got == "/resolved/arjun"
    assert calls == ["arjun.exe", "arjun"], "应先试 executable，再回退注册名"


def test_resolve_configured_tool_prefers_executable(monkeypatch):
    """executable 能解析时不应触发回退。"""
    calls = []

    def _fake_resolve(name):
        calls.append(name)
        return "/resolved/" + name

    monkeypatch.setattr(tool_registry, "resolve_tool_path", _fake_resolve)

    assert tool_registry.resolve_configured_tool(
        "arjun", {"executable": "arjun.exe"}) == "/resolved/arjun.exe"
    assert calls == ["arjun.exe"]


def test_resolve_configured_tool_handles_missing_config(monkeypatch):
    """无配置时按注册名解析。"""
    monkeypatch.setattr(tool_registry, "resolve_tool_path", lambda n: "/r/" + n)
    assert tool_registry.resolve_configured_tool("foo", None) == "/r/foo"


def test_tool_available_never_raises(monkeypatch):
    """可用性判定必须吞异常（绝不因探测失败打断扫描）。"""
    def _boom(_name):
        raise RuntimeError("probe failed")

    monkeypatch.setattr(tool_registry, "resolve_tool_path", _boom)
    assert tool_registry.tool_available("anything") is False


# ============================================================
# 4) 自动发现：排除第三方内部二进制与人工套件
# ============================================================
@pytest.fixture
def _allow_all_executables(monkeypatch):
    """跳过磁盘存在性检查，专测路径深度/前缀规则。"""
    monkeypatch.setattr(tool_registry, "_executable_candidates", lambda _p: True)


def test_auto_discovery_includes_flat_and_one_dir(_allow_all_executables):
    root = tool_registry.THIRDPARTY_PATH
    assert tool_registry._auto_discovery_included(root / "nuclei.exe")
    assert tool_registry._auto_discovery_included(root / "arjun" / "arjun.exe")


def test_auto_discovery_excludes_deep_internal_binaries(_allow_all_executables):
    """第三方套件自带的深层内部二进制与 OneForAll 的 massdns 都不该被登记为受管工具。"""
    root = tool_registry.THIRDPARTY_PATH
    assert not tool_registry._auto_discovery_included(
        root / "some-suite" / "jre" / "bin" / "java.exe")
    assert not tool_registry._auto_discovery_included(
        root / "OneForAll" / "thirdparty" / "massdns" / "bin" / "massdns.exe")


# ============================================================
# 5) thirdparty-only 工具的门禁必须用 tool_available（原 gospider 实测事故）
# ============================================================
def test_ehole_resolvable_via_registry_not_which():
    """thirdparty-only 工具的门禁必须走 tool_available，**不能**依赖 shutil.which。

    与 arjun 同类的 dead-tool bug：`run_ehole_finger_async`（recon.py:119）原本的
    门禁是 `shutil.which("EHole")`，而 EHole 在 `thirdparty/EHole/` **子目录**下、
    不在系统 PATH ⇒ 判定恒 False ⇒ 函数第一行返回空 ⇒ 指纹增强静默跳过。
    它是 `fingerprint` 能力链的**唯一**候选。

    ⚠️ 2026-10-15 二次修正（原 `test_gospider_resolvable_via_registry_not_which`，
       主体先改 EHole）：
       gospider 已按 TOOLS_10_GAP.md §6 退役并从治目/各清单删除 ⇒ 原断言
       （`tool_available("gospider") is True`）已不可能成立。**教训保留、主体改指 EHole**。

    ⚠️ 2026-10-15 第三次修正（环境失真）：
       原断言 `assert shutil.which("EHole") is None`（"确认它确实不在 PATH"）
       **在本机为假** —— 用户自建的渗透工具目录 `C:\\Users\\39624\\bin\\EHole.EXE`
       真在 PATH 上（与 `thirdparty/Ehole/EHole.exe` sha256 相同，是同一份二进制）。
       该断言测的是**宿主机属性**（PATH 恰好没有它），不是**平台属性**
       （解析不依赖 PATH）⇒ 环境一变守卫就失真，正是本项目反复踩的坑。
       ⛔ 不得为了让守卫变绿而删断言或改 skip。
       ⇒ 改为**因果式**断言：把 `shutil.which` 打桩成恒 None（模拟 PATH 上没有它），
         在此前提下仍断言 `tool_available("EHole") is True` —— 这才是本守卫
         真正要保护的不变量（门禁退回 which 会让 thirdparty 子目录型工具被静默跳过）。
         另保留一条**正向**断言：which 找得到时 tool_available 同样为真（不制造假阴性）。

    实测（_runtime_cache/verify/acc/）：`resolve_tool_path("EHole")` 命中 PATH 上的
    `C:\\Users\\39624\\bin\\EHole.EXE`；which 置 None 后仍能解析到 thirdparty 目录型分发。
    """
    import shutil

    from vulnclaw.core import utils as _utils

    assert tool_registry.tool_available("EHole") is True

    # 因果式：PATH 上没有它时，平台仍必须解析得到（目录型分发分支）。
    # ⚠️ 必须先清两层缓存：`utils._TOOL_CACHE` 与 `tool_registry._PATH_CACHE`
    #    都记住了上一次的解析结果，不清就打桩无效（会命中缓存的 PATH 结果）。
    orig_which = shutil.which
    shutil.which = lambda *a, **k: None  # type: ignore[assignment]
    try:
        _utils._TOOL_CACHE.clear()
        _utils._TOOL_CACHE_STAMP = None
        _utils._TOLD_MISSING.clear()
        tool_registry._PATH_CACHE.clear()
        tool_registry._PATH_CACHE_STAMP = None
        assert tool_registry.tool_available("EHole") is True
        _no_path = tool_registry.resolve_tool_path("EHole")
        assert _no_path and os.path.isfile(_no_path), _no_path
    finally:
        shutil.which = orig_which  # type: ignore[assignment]
        _utils._TOOL_CACHE.clear()
        _utils._TOOL_CACHE_STAMP = None
        tool_registry._PATH_CACHE.clear()
        tool_registry._PATH_CACHE_STAMP = None

    # 正向：which 找得到时同样为真（不得因打桩残留把门禁变成假阴性）
    assert tool_registry.tool_available("EHole") is True


# ============================================================
# 5b) 工具成功判据可配置：ok_returncodes + fail_output_markers
#     （2026-10-15 EHole 事故：返回码恒 1 ⇒ 成功被判失败 ⇒ 健康治理隔离 600s）
# ============================================================
class TestJudgeToolSuccess:
    """`_judge_tool_success` 的行为守卫。

    病灶（实测矩阵 `_runtime_cache/verify/acc/ehole_rc_matrix.py`）：
    EHole 的返回码**恒为 1**，成功 / 无命中 / 列表文件不存在 / 指纹库缺失
    四种情形全是 1 ⇒ `success = (returncode == 0)` 对它零区分度：
      · 只认 rc==0 ⇒ 真成功也被记失败，健康治理连记 3 次后隔离 600s，
        指纹能力再次变成静默零产出（"✅ 型静默失能"）；
      · 简单把 1 加进成功码 ⇒ 列表文件写错、指纹库丢失这两类**真失败**
        会被判成成功，即 trivy 同型缺陷（把"命令没跑成"与"跑了但没结果"
        混为一谈）。
    ⇒ 双条件：返回码在**显式声明**的集合内 **且** 输出不含**显式声明**的失败标记。

    设计红线（守卫逐条钉住）：
      1. 未声明任何键 ⇒ 行为与历史**逐字节一致**（rc==0），全仓既有工具零变化；
      2. 失败标记**优先于**返回码（rc==0 但有 [error] 仍算失败）；
      3. 配置写坏（ok_returncodes 非整数）⇒ fail-closed 回退默认判据，
         绝不因为 YAML 错误放宽成功语义；
      4. EHole 的两个键必须在 `thirdparty/tools.yaml`（tracked）里**显式存在**
         —— 不能只依赖 untracked 的 tools_auto.yaml（二进制指纹一变就被重写掉）。
    """

    @staticmethod
    def _judge(rc, stdout="", stderr="", config=None):
        return tool_registry._judge_tool_success(
            "t", rc, stdout, stderr, config or {})

    # ---- 1) 默认路径与历史一致（未声明任何键）----
    def test_default_path_unchanged_rc_zero(self):
        assert self._judge(0) == (True, "")

    def test_default_path_unchanged_rc_nonzero(self):
        assert self._judge(1) == (False, "")
        assert self._judge(2, "[error] boom") == (False, "")

    # ---- 2) 显式声明 ok_returncodes 才放宽 ----
    def test_ok_returncodes_widens_acceptance(self):
        cfg = {"ok_returncodes": [0, 1]}
        assert self._judge(1, "", "", cfg) == (True, "")
        assert self._judge(0, "", "", cfg) == (True, "")
        assert self._judge(2, "", "", cfg)[0] is False

    # ---- 3) 失败标记优先于返回码 ----
    def test_fail_marker_beats_returncode_zero(self):
        """rc==0 但输出含 [error] ⇒ 仍算失败（真失败不许因返回码漂亮而洗白）。"""
        cfg = {"ok_returncodes": [0, 1], "fail_output_markers": ["[error]"]}
        ok, reason = self._judge(0, "2026/10/15 [error] fingerprint file error!!!",
                                 "", cfg)
        assert ok is False
        assert "[error]" in reason

    def test_fail_marker_matches_in_stderr(self):
        cfg = {"ok_returncodes": [0, 1], "fail_output_markers": ["[error]"]}
        ok, _ = self._judge(1, "", "[error] the input file is wrong!!!", cfg)
        assert ok is False

    def test_fail_marker_is_case_insensitive(self):
        cfg = {"fail_output_markers": ["[ERROR]"]}
        ok, _ = self._judge(1, "x [error] y", "", cfg)
        assert ok is False

    def test_ehole_shape_success_with_rc_one(self):
        """EHole 成功形态：rc=1、无 [error]、-o 文件非空 ⇒ 必须判成功。"""
        cfg = {"ok_returncodes": [0, 1], "fail_output_markers": ["[error]"]}
        ok, reason = self._judge(1, "banner... 致远OA nginx 200", "", cfg)
        assert ok is True and reason == ""

    # ---- 4) 配置写坏时 fail-closed ----
    def test_malformed_ok_returncodes_falls_back_to_default(self):
        cfg = {"ok_returncodes": "not-a-list-of-ints"}
        assert self._judge(1, "", "", cfg) == (False, "")

    def test_malformed_marker_entries_ignored(self):
        cfg = {"fail_output_markers": ["", None, "  "]}
        assert self._judge(0, "clean", "", cfg) == (True, "")

    # ---- 5) 真实配置必须显式声明这两个键（tracked，非 auto 派生）----
    def test_ehole_config_declares_judgement_keys(self):
        """EHole 的判据键必须在 tracked 的 tools.yaml 里显式存在。

        只写在 untracked 的 tools_auto.yaml 是不够的：`discover_auto_tools()`
        在二进制 size/mtime 变化时会**整条重写**该条目，把新字段连带抹掉。
        """
        cfg = tool_registry.load_tool_config("EHole")
        assert cfg is not None, "EHole 未在 tools.yaml 声明（应从 tools_auto 提升）"
        assert cfg.get("ok_returncodes") == [0, 1], cfg
        assert cfg.get("fail_output_markers") == ["[error]"], cfg

    def test_ehole_still_declared_in_governance_directory(self):
        """治目是唯一权威：EHole 必须仍在 tool_directory.yaml 里声明。"""
        import re as _re
        from pathlib import Path as _P
        text = (_P(tool_registry.TOOLS_CONFIG_PATH).parent.parent
                / "src" / "vulnclaw" / "core" / "data" / "tool_directory.yaml"
                ).read_text(encoding="utf-8")
        assert _re.search(r"^\s{2}EHole:", text, re.M), "治目丢失 EHole 声明"

    # ---- 6) 治理层必须真的消费这个判据（防"函数加了但没人用"）----
    def test_run_tool_impl_uses_judge_helper(self):
        """AST 机械守卫：`_run_tool_impl` 必须经 `_judge_tool_success` 判成功。

        防的是"加了可配置判据、但执行路径仍在用旧裸表达式"的假接线。
        两条断言：
          1. 函数体内出现对 `_judge_tool_success` 的调用；
          2. 不得出现裸 `returncode == 0` / `returncode != 0` 判定（默认分支
             只允许存在于 `_judge_tool_success` 自身）。

        ⚠️ 2026-10-15 修正：`_run_tool_impl` 是 **AsyncFunctionDef**，只查
        `FunctionDef` 会一个节点都找不到 ⇒ 守卫变成永不执行的空转（M1 因此
        SURVIVED）。async/sync 两种都要查。
        """
        import ast as _ast
        from pathlib import Path as _P
        tree = _ast.parse(_P(tool_registry.__file__).read_text(encoding="utf-8"))
        impl = [n for n in _ast.walk(tree)
                if isinstance(n, (_ast.FunctionDef, _ast.AsyncFunctionDef))
                and n.name == "_run_tool_impl"]
        assert len(impl) == 1, f"_run_tool_impl 应有且仅有一个定义，实际 {len(impl)}"
        impl = impl[0]

        calls_judge = any(
            isinstance(sub, _ast.Call)
            and isinstance(sub.func, _ast.Name)
            and sub.func.id == "_judge_tool_success"
            for sub in _ast.walk(impl))
        assert calls_judge, "_run_tool_impl 未调用 _judge_tool_success（成功判据假接线）"

        bare = []
        for sub in _ast.walk(impl):
            if not (isinstance(sub, _ast.Compare) and isinstance(sub.left, _ast.Name)
                    and sub.left.id == "returncode"):
                continue
            for _op in sub.ops:
                if isinstance(_op, (_ast.Eq, _ast.NotEq)):
                    bare.append(sub.lineno)
        assert not bare, f"_run_tool_impl 仍裸用 returncode 判定: 行 {bare}"


# ============================================================
# 6) gitleaks 作为 secret_scan 能力的第二意见（secret_scan 曾 only 声明未接线）
# ============================================================
@pytest.mark.asyncio
async def test_analyze_js_deep_gitleaks_second_opinion(monkeypatch):
    """gitleaks 作为 secret_scan 能力的第二意见：JS 深度分析应把其发现的密钥并入
    findings['secrets']（secret_scan 曾 only 声明未接线）。

    用 fake run_tool 喂一份 gitleaks 风格 JSON 报告，验证「解析 + 合并 + 去占位」
    这段我写的接线逻辑（不依赖外部进程——gitleaks 二进制在真实环境的人工验证已通过，
    pytest + Windows 下子进程句柄继承会报 WinError 6，属环境问题非接线 bug）。
    """
    import json as _json

    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        args = list(args or [])
        captured["args"] = args
        if "-r" in args:
            out = args[args.index("-r") + 1]
            report = [{
                "RuleID": "stripe-access-token",
                "Secret": "sk_live_abc123DEF456ghi789JKL012mno345",
                "File": "x",
            }]
            with open(out, "w", encoding="utf-8") as f:
                _json.dump(report, f)
        return {"success": True, "returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(tool_registry, "tool_available", lambda _n: True)
    monkeypatch.setattr(tool_registry, "run_tool", _fake_run_tool)

    import vulnclaw.modules.collectors as collectors
    findings = await collectors.analyze_js_deep(
        "var k='sk_live_abc123DEF456ghi789JKL012mno345';",
        base_url="https://x.com", source_url="https://x.com/a.js")

    # 确认门禁 + 调用旗标确实走的是 gitleaks 真实形态
    assert any(a == "detect" for a in captured["args"]), captured["args"]
    assert any(a == "--no-git" for a in captured["args"])
    types = {s["type"] for s in findings["secrets"] if isinstance(s, dict)}
    assert any(t.startswith("Gitleaks:") for t in types), \
        f"gitleaks 第二意见未生效: {findings['secrets']}"


@pytest.mark.asyncio
async def test_analyze_js_deep_gitleaks_missing_is_silent(monkeypatch):
    """gitleaks 缺失时，JS 分析不得抛异常、不得中断（降级为仅内置正则）。"""
    # collectors 在方法内 `from vulnclaw.core.tool_registry import tool_available`，
    # 每次调用都会重新解析该名字，故 patch 源模块即可生效。
    monkeypatch.setattr(tool_registry, "tool_available", lambda _n: False)
    import vulnclaw.modules.collectors as collectors

    findings = await collectors.analyze_js_deep(
        "var a=1;", base_url="https://x.com", source_url="https://x.com/a.js")
    assert isinstance(findings, dict)
    assert "secrets" in findings


# ============================================================
# 7) 脚本型工具不能直接 exec：命令构建须前插解释器（nikto=.py 包装，曾 returncode=-1）
# ============================================================
def test_build_command_prepends_interpreter():
    """Windows 不能直接 exec .py/.pl。.py 前插 sys.executable、.pl 前插 perl、
    .exe 原样。否则 nikto(thirdparty/nikto/nikto.py 是 perl 脚本的 python 薄包装)
    在 run_tool 处必 returncode=-1 静默失败。"""
    from vulnclaw.core import tool_registry as tr
    import sys
    import shutil

    assert tr._build_command("thirdparty/nikto/nikto.py", ["-H"]) == \
        [sys.executable, "thirdparty/nikto/nikto.py", "-H"]
    assert tr._build_command("x.pl", ["a"]) == \
        [(shutil.which("perl") or "perl"), "x.pl", "a"]
    assert tr._build_command("thirdparty/arjun/arjun.exe", ["-u", "x"]) == \
        ["thirdparty/arjun/arjun.exe", "-u", "x"]


@pytest.mark.asyncio
async def test_run_nikto_parses_vulnerabilities_and_filters_fail(monkeypatch):
    """run_nikto 解析 nikto JSON 的 `vulnerabilities`（非 `items`），保留真实漏洞、
    过滤 id=='FAIL' 的连接失败项，并给 perl 注入 LC_ALL=C 等 locale 变量防崩。

    用 fake run_tool 喂样本，hermetic（不依赖 perl/网络）。真实执行已在手动验证中跑通。
    """
    import json as _json

    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, env=None, **kw):
        captured["env"] = env
        args = list(args or [])
        if "-o" in args:
            out = args[args.index("-o") + 1]
            report = [{
                "host": "http://x.com", "port": "80",
                "vulnerabilities": [
                    {"id": "999990", "method": "GET", "url": "/admin",
                     "msg": "Interesting backup file found"},
                    {"id": "FAIL", "method": "GET", "url": "/",
                     "msg": "Unable to connect to 1.2.3.4:80."},
                ],
            }]
            with open(out, "w", encoding="utf-8") as f:
                _json.dump(report, f)
        return {"success": True, "returncode": 0, "stdout": "", "stderr": ""}

    # 门禁：nikto.py 存在 → tool_available 必须为真（否则此前 nikto 能力形同虚设）
    assert tool_registry.tool_available("nikto") is True

    import vulnclaw.modules.vuln_scanner.cve_nuclei as cn
    # cve_nuclei 在模块顶部 `from ... import run_tool`，需 patch 该模块引用本身
    monkeypatch.setattr(cn, "run_tool", _fake_run_tool)
    findings = await cn.run_nikto("http://x.com", timeout=30)

    # 断言：注入了 locale 环境变量（perl 防崩，且不覆盖 PATH —— 合并而非替换）
    assert captured["env"]["LC_ALL"] == "C"
    # 断言：真实漏洞保留、FAIL 连接失败项被过滤
    assert len(findings) == 1, findings
    assert findings[0]["template"] == "nikto:999990"
    assert findings[0]["url"] == "http://x.com"
    assert findings[0]["info"] == "Interesting backup file found"


@pytest.mark.asyncio
async def test_run_nikto_missing_is_silent(monkeypatch):
    """nikto 缺失时，run_nikto 返回 [] 且不抛异常（fail-closed，不影响社区线）。"""
    import vulnclaw.modules.vuln_scanner.cve_nuclei as cn
    # cve_nuclei 在模块顶部 `from ... import tool_available`，需 patch 该模块引用本身
    monkeypatch.setattr(cn, "tool_available", lambda _n: False)
    assert await cn.run_nikto("http://x.com", timeout=30) == []


# ============================================================
# 5) 清单一致性 +「声明 ↔ 接线」守卫（2026-09-18）
# ============================================================
# 背景：本项目曾同时存在 5 套互不同步的工具清单 ——
#   ① core/data/tool_directory.yaml（治理权威）
#   ② thirdparty/tools.yaml（运行参数，手写）
#   ③ thirdparty/tools_auto.yaml（discover_auto_tools 自动生成）
#   ④ ai/tools.py 的 specs（AI 可调用 CLI，硬编码）
#   ⑤ core/tool_registry._TOOL_FALLBACKS（失败兜底文案）
#
# 差异本身不可怕，可怕的是**无声的差异**：
#   · arjun  —— 门禁/参数/解析 5 处错，代码在跑但永远返回空；
#   · commix —— cross_verify.py 在 `run_tool("commix")`，却不在任何清单里
#                → tool_available 恒 False → CMDi 开源二次对照从未执行过。
#                （2026-10-15：该工具**已退役**，见下方白名单说明与 TOOLS_10_GAP.md §9
#                 —— 它同样不在 `core/utils.py::THIRDPARTY_TOOLS` 里，
#                 `--download-thirdparty` 永远取不到，属"结构性不可得"。）
# 本组断言把差异收敛为**显式白名单**（每条必须写理由）：新增差异会让测试失败，
# 逼作者三选一：真接线 / 如实声明 / 写进白名单并说明为什么可以不同步。
# ⚠️ `re` 已在文件顶部 import（见 :21）—— 此处**不得**重复 import（ruff F811）。
from pathlib import Path  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"

# 治理目录已声明，但三套"运行清单"里都没有 —— 每条给出**为什么可以不在**。
_GOVERNED_NOT_IN_RUNTIME_MANIFESTS = {
    "codeql": "SAST：由 code/engines/codeql_adapter.py 直调，不经 run_tool/tools.yaml",
    "slither": "Solidity SAST：runners/code_audit_runner.py:507-576（Step 2.7）与 "
               "dag/executor.py:744-752（code_scan gather）经 "
               "code/engines/slither_adapter.py 使用 venv Python -m slither 直调；"
               "pip 型入口不经 run_tool/tools.yaml",
    # 2026-10-10 修正：原理由「code audit 路径直调」**当时是假的** —— 全仓并没有
    # trivy 调用点，属"已声明未接线"（与 amass 条目同型的空头理由）。现已真正接线：
    # ① runners/code_audit_runner.py Step 2.6（二进制缺失时 errors.append，不静默）
    # ② dag/executor.py code_scan 的 asyncio.gather 并行分支
    # 两者都经 code/engines/trivy_adapter.py 直调，不经 run_tool/tools.yaml。
    "trivy": "配置/IaC 扫描：由 code/engines/trivy_adapter.py 直调（2026-10-10 接线，"
             "不经 run_tool/tools.yaml）；二进制实测可用（thirdparty/trivy.exe，"
             "trivy config 实测 rc=0）",
    # 2026-12-06：A 层合约 fuzz 接线（Foundry forge）。runners/code_audit_runner.py
    # Step 2.8 + dag/executor.py code_scan 分支经 code/engines/fuzz_adapter.py 直调
    # forge test --json（asyncio.create_subprocess_exec + kill_subprocess_on_timeout
    # 治理内超时保护）；二进制 foundryup 装于 ~/.foundry/bin（get_tool_path
    # known-install-dirs 探测命中），不经 run_tool/tools.yaml。
    "forge": "Solidity 动态 fuzz：code/engines/fuzz_adapter.py 直调 forge test --json（"
             "2026-12-06 接线，治理内超时保护，不经 run_tool/tools.yaml）；"
             "二进制 v1.10.1（~/.foundry/bin，foundryup 安装）",
    # ⚠️ 2026-12-14 **移除 cast 豁免**：治目 tool_directory.yaml 同步删掉了 cast
    # 声明 —— A 层只读链上验证已改为直连 JSON-RPC（onchain_adapter 内置 keccak-256
    # + eth_call/eth_getStorageAt），不再调用 Foundry 二进制；白名单与治目成对存在，
    # 治目不再声明它则此处必须移除（否则会被判定为口径漂移）。
    "nikto": "由 cve_nuclei.run_nikto 经 run_tool('nikto') 直调，参数硬编码故无需 tools.yaml 配置",
    "amass": "已声明且二进制可执行（--probe 实测 EXECUTABLE），但尚无调用点。"
             "2026-10-14 实测三处更正：`amass enum` 默认即被动（-passive 已废弃，"
             "主动需显式 -active/-brute）；`-timeout` 单位是**分钟**；且本机跑不出"
             "可解析结果（%APPDATA%\\amass 不可写，重定向后仍 90s 超时 + -o 文件"
             "0 主机名）⇒ 接线会制造「执行成功但解析为空」的假阴性，故**有意不接线**。"
             "详见 tool_directory.yaml 的 amass 条目。",
    # 2026-10-15 移除 "commix" 条目：该工具已删除（治目声明 + cross_check 候选 +
    #   cross_verify.py 的 _run_commix 调用点全部移除）。理由见 TOOLS_10_GAP.md §9：
    #   它**不在** `core/utils.py::THIRDPARTY_TOOLS`（2706-2865，15 项）里 ⇒
    #   `python scan.py setup --download-thirdparty` 永远取不到 ⇒ 结构性不可得。
    #   ⚠️ 本白名单的语义是"治目已声明但运行清单里没有"——治目不再声明它，
    #   故这里也必须移除（否则会因"白名单里的名字已不在治目"而被守卫判定为口径漂移）。
    "wevtutil": "P0-2 主机取证：Windows 系统自带（System32，不在 thirdparty/），"
                "由 modules/forensics/host_collector.py 经 run_tool('wevtutil') 直调；"
                "参数（qe/.../f:xml）在 build_wevtutil_args 内完整构造，故无需 tools.yaml 配置",
    # 2026-10-18 补录：本地直通名（scripts/ctf_benchmark.py 基准框架专用，非外置二进制）。
    # run_tool 对这两个名走 _run_passthrough 直通分支（tool_registry.py:1313），
    # argv 由脚本完整构造（venv python + fixture.py / scan.py CLI），无需 tools.yaml
    # 运行参数；治理三件事（pre_run/post_run/审计）照常生效。
    "__ctf_fixture__": "CTF 基准本地 fixture：run_tool('__ctf_fixture__') 直通执行 "
                       "_runtime_cache/ctf_bench/<id>/fixture.py（标准库 HTTP 服务，"
                       "127.0.0.1 单题端口），仅 scripts/ctf_benchmark.py 调用，"
                       "无需 tools.yaml 配置",
    "__ctf_scanner__": "CTF 基准扫描器自测：run_tool('__ctf_scanner__') 直通执行本仓 "
                       "scan.py（scan -t URL --profile X --no-proxy --no-passive "
                       "--initial-qps 1），仅 scripts/ctf_benchmark.py 调用，"
                       "无需 tools.yaml 配置",
    # 2026-11-15 删除 trufflehog / feroxbuster 两条白名单：二者二进制实测已安装
    #   （thirdparty/trufflehog.exe --version => 3.99.8；feroxbuster.exe --version
    #   => 2.13.1，均 rc=0），且 discover_auto_tools() 已把它们扫进
    #   thirdparty/tools_auto.yaml ⇒ 已满足 test_governed_tools_exist_in_some_
    #   runtime_manifest 的「出现在某套运行清单」判据，豁免不再成立，必须删除
    #   （test_manifest_whitelist_entries_are_not_stale 的反向语义：进清单即删白名单）。
    #   二者仍**未**写进手写 thirdparty/tools.yaml（缺经核验的 -h 旗标与输出解析契约，
    #   禁止猜旗标），故此处只删白名单、不补 tools.yaml；见下方
    #   test_installed_fallback_candidates_stay_last_and_unpinned 的新事实断言。
}

# AI 可调用（ai/tools.py specs）但参数不在 tools.yaml/tools_auto 的 —— 参数自足构造。
_AI_SPEC_SELF_CONTAINED = {
    "curl": "系统 PATH 工具；参数（-sS -i）在 ai/tools.py 的 lambda 内完整构造",
    "sqlmap": "经 venv 解释器包装执行（deepsec/sqlmap_wrapper），参数由 wrapper 提供",
}


def _load_yaml_tool_names(rel: str) -> set:
    """读 thirdparty/*.yaml 的 tools 段键名（结构异常时返回空集，不抛）。"""
    import yaml
    p = _ROOT / rel
    if not p.exists():
        return set()
    try:
        d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return set()
    t = d.get("tools") if isinstance(d, dict) else None
    return set(t.keys()) if isinstance(t, dict) else set()


def _load_directory():
    """返回 (tools 名集合, 完整目录 dict)。"""
    import yaml
    d = yaml.safe_load(
        (_SRC / "vulnclaw" / "core" / "data" / "tool_directory.yaml")
        .read_text(encoding="utf-8")) or {}
    return set((d.get("tools") or {}).keys()), d


def _load_ai_specs() -> set:
    """AST 提取 ai/tools.py::_register_cli_tools 的 specs 工具名（模块级常量元组）。"""
    import ast
    t = ast.parse((_SRC / "vulnclaw" / "ai" / "tools.py").read_text(encoding="utf-8"))
    out = set()
    for n in ast.walk(t):
        if (isinstance(n, ast.Assign)
                and any(isinstance(x, ast.Name) and x.id == "specs" for x in n.targets)
                and isinstance(n.value, ast.List)):
            for el in n.value.elts:
                if isinstance(el, ast.Tuple) and el.elts and isinstance(el.elts[0], ast.Constant):
                    out.add(el.elts[0].value)
    return out


# 2026-10-25：白名单的**反向断言**。
# 为什么需要它：原白名单只有单向语义（"治目声明了但运行清单没有" ⇒ 豁免），
# 于是**工具装好并补齐 tools.yaml 参数后，白名单条目会永远留着**，把真实差异
# 悄悄豁免掉 —— 这正是本项目反复出现的"守卫变橡皮章"形态。
# 判定口径（2026-10-25 实测校正）：只看**人为维护**的两处 ——
#   `thirdparty/tools.yaml`（手写运行参数）与 `ai/tools.py` 的 specs。
#   ⚠️ **不能**把 `tools_auto.yaml` 算进来：它是 `discover_auto_tools()` 扫盘
#   自动派生的，**跑测试本身就会重写它**（实测：先探测得到交集 {trivy}，
#   跑完一轮 pytest 后同一份代码得到 {trivy, nikto} —— nikto 是被自动扫进去的）。
#   拿一个会被测试改写的文件当判据 = 守卫自身不确定。
#   semgrep/codeql/slither/trivy/nikto 的豁免理由是"参数不经 tools.yaml"
#   （硬编码或适配器直调），与"工具根本不在清单里"是两类，故它们不该被判 stale。
# ⚠️ 不联网；纯静态读文件。
def test_manifest_whitelist_entries_are_not_stale():
    """白名单里的名字若已写进手写参数清单，豁免必须删除（否则守卫变橡皮章）。"""
    handwritten = _load_yaml_tool_names("thirdparty/tools.yaml") | _load_ai_specs()
    assert len(handwritten) >= 5, f"手写清单解析异常: {len(handwritten)}"
    stale = sorted(set(_GOVERNED_NOT_IN_RUNTIME_MANIFESTS) & handwritten)
    assert not stale, (
        "以下白名单条目已进入运行清单（tools.yaml/tools_auto.yaml/ai specs），"
        "豁免已失效，请从 _GOVERNED_NOT_IN_RUNTIME_MANIFESTS 删除: " + str(stale))


# 2026-11-25（owner 批准批量升级 + 双锚点核验，取代 2026-11-15「不钉版本」冻结）：
#   前提变更：11-15 冻结的前提是「本次只做声明修复，不扩为版本钉定」；
#   11-25 owner 明确批准批量升级（含 trufflehog/feroxbuster），且钉定带双锚点核验
#   （上游 checksums/官方 API digest + 盘上 sha256 逐字比对）+ --version 取证——
#   「未核验值污染供应链口径」的顾虑已被核验流程消解，冻结前提失效，语义翻转：
#   ① ver 与 sha256 **必须**声明（口径从「不编造」升级为「已核验才许钉」）；
#   ② 仍必须在至少一条能力链 candidates 里；
#   ③ 仍必须排链尾（fallback 定位不变）。
#   证据链：docs/reports/TOOL_VERSION_BATCH_20261125.md（trufflehog 3.99.8→3.100.1、
#   feroxbuster 2.13.1→2.14.0，双锚点+--version 取证全录；owner 指令见当日账本）。
def test_installed_fallback_candidates_stay_last_and_pinned():
    """双锚点核验升级后的 fallback 候选：① ver+sha256 已钉 ② 在链里 ③ 排链尾。"""
    import yaml
    d = yaml.safe_load(
        (_SRC / "vulnclaw" / "core" / "data" / "tool_directory.yaml")
        .read_text(encoding="utf-8")) or {}
    tools = d.get("tools") or {}
    caps = d.get("capabilities") or {}
    fallbacks = {"trufflehog", "feroxbuster"}
    assert fallbacks <= set(tools), (
        f"末位候选未在治目 tools 段声明: {sorted(fallbacks - set(tools))}")
    for name in sorted(fallbacks):
        spec = tools.get(name) or {}
        declared_ver = spec.get("ver")
        declared_sha = spec.get("sha256")
        assert declared_ver and declared_sha, (
            f"{name} 升级后必须钉定 ver+sha256（双锚点核验后的供应链口径）: "
            f"ver={declared_ver!r} sha256={declared_sha!r}")
        # 必须在至少一条能力链里（否则声明无意义）
        chains = [c for c, s in caps.items()
                  if name in ((s or {}).get("candidates") or [])]
        assert chains, f"{name} 不在任何 capabilities.candidates 里，声明无意义"
        for c in chains:
            cands = (caps.get(c) or {}).get("candidates") or []
            assert cands[-1] == name, (
                f"{c} 链里 {name} 不是最后一位（实际 {cands}）——"
                "已装但未经输出契约核验的候选只能作 fallback，不能抢占 primary")


def _run_tool_literals() -> set:
    """扫 src/**/*.py 里 `run_tool("name", ...)` 的字面量工具名。"""
    pat = re.compile(r"run_tool\(\s*[\"']([\w.\-]+)[\"']")
    out = set()
    for p in _SRC.rglob("*.py"):
        out |= set(pat.findall(p.read_text(encoding="utf-8", errors="replace")))
    return out


def test_governed_tools_exist_in_some_runtime_manifest():
    """治理目录声明的工具，必须出现在某套运行清单里，或列入白名单并写明理由。"""
    dir_tools, _ = _load_directory()
    runtime = (_load_yaml_tool_names("thirdparty/tools.yaml")
               | _load_yaml_tool_names("thirdparty/tools_auto.yaml")
               | _load_ai_specs())
    # 防退化：扫描逻辑写坏会得到空集而"静默通过"
    assert len(dir_tools) >= 25, f"治理目录异常偏小，解析可能失效: {len(dir_tools)}"
    assert len(runtime) >= 10, f"运行清单异常偏小，解析可能失效: {len(runtime)}"
    gap = dir_tools - runtime - set(_GOVERNED_NOT_IN_RUNTIME_MANIFESTS)
    assert not gap, (
        "治理目录声明但不在任何运行清单、且未列入白名单（该工具可能永远跑不到）: "
        + str(sorted(gap)))


def test_run_tool_literal_calls_are_governed():
    """代码里 run_tool 字面量调用的每个工具，治理目录必须已声明。

    这是 commix 那类缺陷的机械拦截：未声明 → resolve 不到路径/参数
    → tool_available 恒 False → 调用永久空转**且不报错**。
    """
    dir_tools, _ = _load_directory()
    lits = _run_tool_literals()
    assert len(lits) >= 8, f"run_tool 字面量调用点异常偏少，扫描可能失效: {sorted(lits)}"
    ungoverned = lits - dir_tools
    assert not ungoverned, (
        "代码 run_tool 调用了但治理目录未声明（会永久空转且不报错）: "
        + str(sorted(ungoverned)))


def test_ai_cli_tools_have_runtime_config_or_whitelist():
    """AI 可调用工具要么有运行参数配置，要么在自足白名单里。"""
    specs = _load_ai_specs()
    runtime = (_load_yaml_tool_names("thirdparty/tools.yaml")
               | _load_yaml_tool_names("thirdparty/tools_auto.yaml"))
    assert len(specs) >= 8, f"ai/tools.py specs 解析异常: {len(specs)}"
    gap = specs - runtime - set(_AI_SPEC_SELF_CONTAINED)
    assert not gap, (
        "AI 可调用但无参数配置且未列入白名单（可能每次调用都失败）: " + str(sorted(gap)))


def test_directory_is_single_source_of_truth():
    """**治目是唯一权威**：其余手写清单的工具名必须都是它的子集。

    清单收敛的正确形态（2026-09-18 定论）：
      · `core/data/tool_directory.yaml` —— **权威源**（能力/危险级/版本/SHA 承诺都在此）；
      · `thirdparty/tools.yaml` —— 手写运行参数，工具名必须是治目子集；
      · `ai/tools.py` 的 specs —— AI 层硬编码，工具名必须是治目子集；
      · `core/tool_registry._TOOL_FALLBACKS` —— 失败兜底文案，键必须是治目子集；
      · `thirdparty/tools_auto.yaml` —— **自动派生**（`discover_auto_tools()` 扫盘生成），
        不是并行清单，故不参与本断言。

    这样"加工具"只有一条正确路径：先在治目声明 → 再在对应清单补参数。
    """
    dir_tools, _ = _load_directory()
    assert len(dir_tools) >= 25, f"治目解析异常: {len(dir_tools)}"

    others = {
        "thirdparty/tools.yaml": _load_yaml_tool_names("thirdparty/tools.yaml"),
        "ai/tools.py::specs": _load_ai_specs(),
        "_TOOL_FALLBACKS": set(getattr(tool_registry, "_TOOL_FALLBACKS", {}) or {}),
    }
    for name, names in others.items():
        assert names, f"{name} 解析为空，扫描可能失效"

    extra = {k: sorted(v - dir_tools) for k, v in others.items() if v - dir_tools}
    assert not extra, (
        "以下清单含治理目录未声明的工具（`tool_available` 会解析不到 → 调用静默空转；"
        f"请先在 tool_directory.yaml 补声明）: {extra}")


# ============================================================
# 7) 工具调用收口守卫：直连 subprocess 不得增长（2026-09-18）
# ============================================================
# 背景：治理网（SHA256 完整性抽检 / quarantine / 危险参数门禁 / 能力降级链 / 调用审计）
# 全部只挂在 `core.tool_registry.run_tool` 上；**任何直连 subprocess 都绕过它们**。
# 存量实测合计 69 处（src/ 40 + scripts/ 29），其中多数合法（调解释器、git、本地脚本），
# 逐一收口是大工程，故本守卫取「**阻止增量**」口径：总数不得超过基线；
# 确需新增直连时，必须在下方显式抬升数字**并在提交信息里说明为什么不能走 run_tool**。
#
# ⚠️ 2026-10-08：原 `_SUBPROCESS_BASELINE = 69` 已**删除**（DSH 核出"三套口径"）。
#    它自 2026-10-04 拆成 src/scripts 两档后**就再无任何 assert 引用**——
#    是个**死常量**，但名字还叫"总上限"，会让后来者以为它仍在生效，
#    并误以为"分类上限之和要 ≤ 69"，成为第三个真相源。
#    ⇒ 单一真源：只有 `_SRC_SUBPROCESS_BASELINE`(40) /
#      `_SCRIPTS_SUBPROCESS_BASELINE`(36) / `_DEVTOOLS_SUBPROCESS_BASELINE`(25) 三档，
#      各自独立、互不联动，总数不设档（否则又是第四个口径）。
#    历史值 69 保留在本注释里仅供溯源，**不可作为判据**。

# 2026-10-04：基线按目录拆开，而不是笼统抬到 70。
# 理由：这条守卫要防的是**产品代码**绕过 `core.tool_registry.run_tool`
# （绕过完整性校验 / 危险参数门禁 / 降级链 / 调用审计）—— 那条路径在运行时。
# 而 `scripts/` 下的是**开发工具**，不在任何运行路径上：
#   scripts/live_proofs.py 调 `git show :<file>` 取修复前版本做活体验证（+1）。
# 把它算进产品额度，等于让开发工具挤占产品代码的安全预算；直接抬到 70 又会
# 悄悄放松对 `src/` 的约束。拆开两边各自设上限，**src/ 的约束分毫未松**
# （src 仍是 40，本次改动前后完全一致）。
# ⚠️ 2026-11-07（**下调**，方向与"放水"相反）：40 -> 36。
#    删除 `src/vulnclaw/core/executor.py`（全仓零生产消费者 + 未收口进 run_tool 的
#    直连 subprocess 存量，该模块独占 4 处：96/104 的 `create_subprocess_exec`、
#    173 的 `taskkill`、179 的 `kill`）⇒ 实测由 38 降到 34。
#    ⇒ 基线跟着实测下调到 36（保持余量 2 不变，语义"还有 2 个额度可用"不变）。
#    若不同步下调，余量会从 2 变成 6 ⇒ 本守卫的**余量锁**会红（它把"余量变大"
#    理解为"有人抬基线放宽额度"）。下调基线不是放宽：上限从 40 收紧到 36。
_SRC_SUBPROCESS_BASELINE = 36
# 2026-10-18：基线 40 保持；_run_passthrough（tool_registry 内，scripts/ctf_benchmark.py
# 治理收口用）+2 个治理内直连，实测 36->38，余量 4->2（见 _ALLOWED_SRC_MARGIN）。
# ⚠️ 2026-10-11 补（扫描器全量审计发现）：`src/` 侧实测 **36**，基线 40 ⇒ **余量 4**，
#   而断言是**单向** `<=` ⇒ 抬基线完全不报警，36→40 区间的增长不可见。
#   `scripts/` 侧的同型缺口已在 GUARD_REPAIR R3 用 `==` 补锁（那边余量本就是 0）。
#
#   ⚠️ 这里**不能**照抄 `==`：src 侧余量 4 是**有意保留**的（上面 :556-558 记录了
#   拆分额度的理由），直接 `== 36` 会把 src 侧变成零余量、挡住合理直连。
#   ⇒ 改为：**余量必须被显式声明**，且只能取 `_ALLOWED_SRC_MARGIN` 里的值。
#     - 偷偷抬基线（40→44）⇒ 余量变 8 ∉ {4} ⇒ 红
#     - 新增直连（36→37）    ⇒ 余量变 3 ∉ {4} ⇒ 红（余量被吃掉也能发现）
#     - 确实需要更大余量      ⇒ 必须改 `_ALLOWED_SRC_MARGIN` 并在 :560 写明理由
# 2026-12-06：36 -> 37 —— code/engines/fuzz_adapter.py 新增 1 处
# asyncio.create_subprocess_exec（forge test --json，治理内超时保护
# kill_subprocess_on_timeout，A 层合约 fuzz 接线，lead 验收登记）。
# 余量 2 -> 1：forge 直调与 slither/trivy 同模式（适配器直调，二进制路径
# 经 get_tool_path 治理解析，豁免理由见 forge 条目）。
_ALLOWED_SRC_MARGIN = frozenset({0, 1})
# 2026-12-14：onchain_adapter.py 的 cast call 直连（asyncio create_subprocess_exec）
# **已移除** —— 改为直连 JSON-RPC（内置 keccak-256 + eth_call），src 侧直连实测
# 36 -> 35 ⇒ 余量 0 -> 1，仍在 _ALLOWED_SRC_MARGIN = {0, 1} 内，**未抬基线**、
# 未放宽上限。2026-12-06 的 {1} -> {0, 1} 变更记录保留于下。
# 2026-12-06：{1} -> {0, 1} —— onchain_adapter.py 新增 1 处治理内直连（asyncio
# create_subprocess_exec，cast call 只读链上验证，A 层 P2），同 fuzz_adapter 模式；
# 0 亦声明合法（额度被治理内用途用满的如实记账）。src 侧上限语义不变。
# 2026-10-18：{4} -> {2} —— ctf_benchmark 直连收编 run_tool 后，原余量 4 中的
# 2 个额度被 _run_passthrough 的治理内直连真实占用（36+2=38），余量剩 2。
# 这是"额度被治理内用途吃掉"的如实记账，不是放宽：src 侧上限语义不变。
# 2026-10-07：30 → 48。**理由（按守卫要求显式说明）**：
#   当天新增 6 个变异验证脚本（`scripts/_mut_verify_env_selfcheck.py` /
#   `_mut_verify_scope_enforcement.py` / `_mut_verify_sast_gitignore.py` /
#   `_mut_verify_jwt_scan.py` 等），**每个都必须以子进程跑 pytest** —— 这是变异
#   验证机制的本体，不是"绕过治理的直连"。它们**不在运行路径**（守卫注释已说明
#   "scripts 不在运行路径"），因此不挤占 `src/` 的安全额度（src 仍卡 40，分毫未松）。
#   ⚠️ 同时本次把本守卫由**文本正则**改为 **AST 判定**：原先 `pat.findall(text)`
#   会把注释里的 `create_subprocess_exec` 数成一处调用（实测假阳性：
#   `dependency_scanner.py` 的注释使 src 40 → 41 报红，代码并无真实新增）。
#   改 AST 后 src 的真实计数 ≤ 40，本守卫对 src/ 的约束**更准且未放松**。
#
# 2026-10-07 第二次修正：48 → 52。**上一次抬基线少算了 2 个，本守卫从 cdb028b2
# 起就一直红着**（实测 dc5581a6 = 50 已超 48）。用 `git show <rev>:scripts/**`
# 重算历史计数确认，不是工作区口径：
#     dc5581a6（本次 T4-1 动手前）= 50  ⇒ 既有失败，非本次引入
#     73be41ba（本次 T4-1 之后）   = 51  ⇒ 本次仅 +1（`_mut_verify_t4.py`）
# 之所以上轮少算：抬基线时按"当天新增脚本"口头点数，没用脚本重算全量。
# 本次仅新增 1 个（`scripts/_mut_verify_t4.py`），与既有 11 个 `_mut_verify_*.py`
# 同性质：**必须以子进程跑 pytest 才能验证变异**，属变异验证机制本体，
# 不是"绕过治理的直连"；且 scripts/ 不在运行路径，不挤占 src/ 的安全额度
# （src 仍卡 40，分毫未松）。
#
# ⚠️ 抬基线的正确做法：先用 `git show <rev>:scripts/**` 重算历史计数再定值，
#    不要口头点数——这正是上一次少算 2 个的原因。
#
# 🔧 2026-10-08 改为**分类计数**（治本，不再陷入"每加一个脚本就红一次"的循环）：
#   把 scripts/ 分成两类，分别设上限：
#     · `_DEVTOOL_PREFIXES`（变异验证/探针/取证类）——它们的存在意义就是
#       "以子进程跑 pytest 才能验证"，直连是**机制本体**，不是绕过治理。
#     · 其余 scripts/ —— 真正的工具脚本，直连受严格约束。
#   为什么必须分类：本项目平均每天新增 1~2 个 `_mut_verify_*.py`（2026-10-07 一天
#   就新增 4个）。单一基线 ⇒ 每加一个必红 ⇒ 守卫被"抬基线"训练成橡皮章，
#   反而失去防护力（这正是 MEMORY 里"橡皮章守卫"假绿的一种）。
#   ⚠️ 分类**只放宽 scripts/**，src/ 的 40 **分毫未松**。
_DEVTOOL_PREFIXES = (
    "_mut_verify_",     # 变异验证：必须 subprocess 跑 pytest
    "_probe_",          # 探针/取证脚本
    "_nondeterminism_", # 非确定性量化探针（同样要跑 pytest）
    "regression_credential",  # 验收凭证生成器（要跑 pytest 拿 junitxml）
)

#分类后的实测值（2026-10-08，`git show` + AST 重算，不是总数、不是口头点数）：
#   开发工具类 = 25   真实工具脚本 = 35
#   ⚠️ 2026-10-16 收紧（36 → 35）：`scripts/agent_legs.py` 的 workbuddy 腿被删除
#      （用户明确不再使用 WorkBuddy/Trae），其唯一的直连 subprocess.run(["tasklist", ...])
#      随之移除 ⇒ scripts/ 侧实测 3 → 2 条。基线必须跟着实测走，余量维持 0。
#      AST 复核：改前 [(144,run),(147,run),(191,run)] / 改后 [(144,run),(147,run)]。
# ⚠️ 我第一版把两个值都设成"总数 60"—— **那是错的**，等于给真实工具脚本放行
#    24 条余量、约束形同虚设；变异验证 M1/M2 两条 SURVIVED 正是这么来的。
#    教训：**分类计数必须按类分别实测**，不能用总数冒充任一类的上限。
# ---------------------------------------------------------------------------
# 🔧 2026-10-08 最终方案：**显式豁免清单**（v1/v2 两种判据都被否，见下）
#
# ⛔ v1「文件名前缀」`_DEVTOOL_PREFIXES`：把脚本命名成 `_mut_verify_*.py`
#    就能自动进宽松额度 ⇒ **改个名就绕过治理**（DSH 核出）。否。
# ⛔ v2「行为性判据」（不被 src/tests 引用 + 只起一次性任务）：
#    判据③要看 subprocess 第一参，判据①②又要扫全文，而"名字出现在某处"≠"被引用"
#    （实测用 stem 子串匹配把 `benchmark`/`__init__` 这类通用词命中进无关文本，
#    referenced 虚增到 43）。数字连改三次仍不稳。否。
#
# ✅ v3「显式豁免清单」：文件名**逐个写死**，每条带理由。
#      · **改名字无效** —— 新名字不在清单里 ⇒ 走严格额度
#      · **加工具必须改本文件** ⇒ 改动落在 diff 里，天然可审计、可 review
#      · 数字稳定（判据是"集合成员"，不是启发式）
#
# 📐 上限 = 实测值，**余量一律为 0**（DSH 要求）。
#    实测（2026-10-08，AST 重算）：豁免清单内 = 25，其余 = 36 ⇒ 基线取 **36**。
#    src/ 仍 40，**分毫未松**。
# ---------------------------------------------------------------------------
_DEVTOOL_ALLOWLIST = {
    # ---- 资产增量监控（2026-11-23）----
    # asset_monitor.py 的 --exec 模式按复扫任务清单逐条拉起扫描 CLI（{url} 模板替换），
    # 机制本体就是子进程（与 gt_matrix.py 同型：每条独立进程/独立 env）；
    # 默认 dry-run 零子进程副作用（守卫 ④ 反证锁定）。目标 URL 来自资产 diff 清单。
    "asset_monitor.py": "复扫执行器 --exec 逐条拉起扫描 CLI（机制本体子进程，默认 dry-run 零执行）",
    # ---- 分布式队列骨架（2026-11-23）----
    # task_queue.py 的 worker 动作按 --runner-cmd 模板拉起扫描 runner（{target}/{profile} 替换），
    # 机制本体就是子进程（队列协议层：执行器必然是子进程，与 gt_matrix/asset_monitor 同型）。
    "task_queue.py": "分布式队列 worker 按模板拉起扫描 runner（机制本体子进程）",
    # ---- 基线跑批工具（2026-11-19）----
    # 墙钟xGT 基线矩阵：**机制本体就是子进程** —— 它要按不同 PROFILE_SCAN_TIMEOUT_S
    # 反复拉起 scan.py（每次独立进程/独立 env，不能在同一进程里跑，否则墙钟与
    # 全局状态互相污染），并用子进程调用 scripts/gt_check.py 打分。
    # ⇒ 直连 subprocess 是它的实现方式，不是绕过 run_tool 的取巧；
    #   目标 URL 来自 scripts/gt/*.json 固定夹具，不接用户输入。
    "gt_matrix.py": "墙钟xGT 基线矩阵：需以子进程按不同墙钟重复拉起 scan.py + gt_check.py",
    # ---- 变异验证脚本：必须以子进程跑 pytest，直连是机制本体 ----
    "_mut_verify_batch1.py": "批次1 变异验证",
    "_mut_verify_batch2.py": "批次2 变异验证",
    "_mut_verify_defect_a.py": "缺陷 A（mark_task_done 时机）变异验证",
    "_mut_verify_defect_b.py": "缺陷 B（去重键口径）变异验证",
    "_mut_verify_defect_ce.py": "缺陷 C+E（截断标记 / 异常不静默）变异验证",
    # 2026-10-09 补登记（第 3 批收口）：与上面 a/b/ce **同类**的变异验证脚本，
    # 上次交付漏登记 ⇒ 全量唯一失败（36→39）。
    # ⚠️ 选「登记」而不是「抬基线到 39」：清单里已有 `_mut_verify_defect_a/b/ce.py`，
    #    把 d/g/i 也登记才**一致**；若抬基线，同类脚本会一半在清单内、一半在清单外。
    "_mut_verify_defect_d.py": "缺陷 D（子域任务日志口径）变异验证",
    "_mut_verify_defect_g.py": "缺陷 G（审计动态 type 标记）变异验证",
    "_mut_verify_defect_i.py": "缺陷 I（max_payloads=None 哨兵）变异验证",
    # ⚠️ 连**变异验证脚本自己**也要登记（它也要 subprocess 跑 pytest）。
    #    写下这条时它刚把自己顶爆：基线 36→37 ⇒ 守卫立刻红。
    #    ⇒ 教训：`scripts/` 下新建任何 `_mut_verify_*.py`，**同一个动作里**必须登记。
    "_mut_verify_subproc_baseline.py": "subprocess 豁免登记守卫的变异验证",
    "_mut_verify_tier_router.py": "T2-5 档位路由「真会切走」断言的变异验证（M-TR1/M-TR2/M-TR3）",
    "_mut_verify_ai_routing_r3.py": "AI 路由 R3：T1-3 候选状态真传出去的守卫变异验证（M3-a/b/c）",
    # ⚠️⚠️ 这是**同一个人在同一天第二次**犯同一个错：项 2 收口时新建了
    #    `_mut_verify_defect_d2.py`（也要 subprocess 跑 pytest）却忘了登记，
    #    **带着一条红的测试提交了**（`test_direct_subprocess_calls_do_not_grow`）。
    #    ⇒ 纪律补充：新脚本 ⇒ **先登记，再跑测试，最后提交**（三步顺序不能颠倒）。
    "_mut_verify_defect_d2.py": "缺陷 D 运行时守卫（M-D1/D2/D3）变异验证",
    # 项 3 收口时新建。⇒ 按「1.新脚本 2.登记 3.跑测试→绿→提交」的顺序，
    #    **这一次先登记再跑测试**（前两次都是反过来，结果都带着红测试提交了）。
    "_mut_verify_defect_i2.py": "缺陷 I 第二处假绿守卫（M-I1/I2/I3）变异验证",
    # 同上三步顺序：新建 → **先登记** → 跑测试 → 提交（前两次都栽在"忘了登记"）
    "_mut_verify_swallow_signal.py": "异常可见性守卫（M-SW1..M-SW5）变异验证",
    "_mut_verify_env_selfcheck.py": "环境自检变异验证",
    "_mut_verify_evidence.py": "凭证守卫变异验证",
    "_mut_verify_jwt_scan.py": "JWT 扫描变异验证",
    "_mut_verify_p03_timings.py": "P0-3 计时变异验证",
    "_mut_verify_phase_breakdown.py": "阶段耗时变异验证",
    "_mut_verify_profile_recon.py": "档位/recon 变异验证",
    # 逆向静态引擎（`engines/re_static_engine.py`，M1..M9）变异验证。**第三次**踩同一个坑：
    # 新脚本落地后先跑了本守卫、看到它红（36→37），才回来登记。
    # ⇒ 顺序仍然是「1.新脚本 → 2.登记 → 3.跑测试 → 4.提交」；本次是**先跑了一次**才发现，
    #    结果一样（没带着红测试提交），但浪费一轮。守卫本身工作正常，没有放宽。
    "_mut_verify_re_static.py": "逆向静态引擎（PE/ELF/APK/DEX）变异验证",
    # 移动端 / 内网 AD 两个引擎的变异验证（同日交付）。**第四次**遇到同一个坑，
    # 但这次**按顺序先登记再跑**：前三次都是先跑守卫、看到 36→3N 红了才回来补登记。
    # ⇒ 顺序「1.新脚本 → 2.登记 → 3.跑测试 → 4.提交」，本次没有浪费任何一轮。
    "_mut_verify_mobile_static.py": "移动端静态引擎（APK/manifest/权限/导出组件）变异验证",
    "_mut_verify_ad_enum.py": "内网 AD 枚举引擎（授权两层/quota/SMB）变异验证",
    "_mut_verify_sast_gitignore.py": "SAST gitignore 变异验证",
    "_mut_verify_scope_enforcement.py": "scope 强制变异验证",
    "_mut_verify_subproc_class.py": "subprocess 分类守卫变异验证",
    "_mut_verify_t4.py": "T4-1 变异验证",
    "_mut_verify_tool_path.py": "工具路径变异验证",
    # ---- 探针 / 取证 ----
    "_probe_env_selfcheck.py": "环境自检探针",
    "_probe_sast_silent_loss.py": "SAST 静默丢失探针",
    "_nondeterminism_probe.py": "非确定性量化探针",
    "recon_lane_ab.py": "P1-4 侦察车道单车道 A/B 探针（子进程隔离 settings 单例）",
    # ---- 验收凭证生成器（要跑 pytest 拿 junitxml）----
    "regression_credential.py": "回归验收凭证生成器",
    # ---- 本机快照生成器（2026-10-26 体检 P3 收口）----
    # `subprocess` 直连是**机制本体**：脚本唯一职责就是调 `pip freeze` 拿依赖快照
    # （`_runtime_cache/requirements-lock.txt`）。`pip freeze` 没有库级 API 稳定面，
    # 走治理网 `run_tool` 反而绕远（治理网管的是扫描工具，不是包管理器自省）。
    "gen_lockfile.py": "pip freeze 依赖快照生成器（_runtime_cache/requirements-lock.txt）",
    # ---- benchmark 账本更新器（2026-11-02 severity 收口会话补登记）----
    # `subprocess.run` 直连是**机制本体**：脚本唯一职责就是用同一个 venv 解释器
    # 复跑 `benchmark.py --save`（继承环境变量 AI_PROBE_ENABLED/XSS_BROWSER_VERIFY），
    # 属 gen_lockfile.py 同类的「机制型直连」，不是扫描工具治理绕过。
    "bench_update.py": "benchmark --save 账本更新器（带基线字节回滚）",
    # ---- 判据级变异器（2026-11-03 T4）----
    # `subprocess.run` 直连是**机制本体**：这个脚本唯一职责就是「改写一处判据 →
    # 用 venv 解释器跑 kill 测试 → 看退出码判 KILLED/SURVIVED」。pytest 没有
    # 进程内 API 能给出「收集失败 / 0 测试 / 断言失败」三态区分（rc=1 vs rc=5），
    # 而这三态区分正是它判定的全部依据 ⇒ 必须是真子进程。
    # 属 gen_lockfile.py / bench_update.py 同类的「机制型直连」。
    "predicate_mutation.py": "判据级变异器（逐候选改一处判据、跑 kill 测试判存活）",
    # ---- 发布门禁（2026-11-04 A11）----
    # 判据⑤要读 `git status --porcelain` 的真实输出，无法用进程内 API 替代；
    # 与 gen_lockfile.py / predicate_mutation.py 同类的「机制型直连」。
    "release_gate.py": "发布门禁（判据⑤须真跑 git status --porcelain 读工作树）",
}
# 2026-11-24：36 -> 38 —— 新增 scripts/corpus_vulhub_eval.py（本会话创建，
# lead 拍板的语料审计工具）：trivy config/fs 双口径对照实验 + 版本探测共 2 处
# subprocess.run，二进制路径经 get_tool_path 治理解析，用途是审计报告而非扫描链路。
# 2026-11-07：35 -> 36 —— 新增 scripts/holdout_from_eval_prf.py（本会话创建，
# 已随 c421487 提交），它需要 subprocess.run 调 eval_prf.py 拿 JSON 输出。
# 这是开发工具（不在运行路径上，与既有 scripts 同类），不是绕过治理网的直连。
# scripts 侧是 == 精确匹配（余量 0），基线必须与实测逐字一致。
_SCRIPTS_SUBPROCESS_BASELINE = 42   # 真实工具脚本（实测 42；2026-11-25 +4 pro_iac_crosscheck.py 对照探针，lead 验收登记；2026-11-24 +2 corpus_vulhub_eval.py；2026-11-07 +1 holdout_from_eval_prf；2026-11-04 release_gate.py 登记进豁免清单后计数回落至 35，基线维持 35）


def test_direct_subprocess_calls_do_not_grow():
    """直连 subprocess 调用点数量不得增长（治理绕过面控制）。

    产品代码（src/）与开发脚本（scripts/）**分别设基线**：
    前者在运行时、必须严守；后者不在运行路径（见 `_SCRIPTS_SUBPROCESS_BASELINE` 注释）。

    ⚠️ 2026-10-07 改 **AST 判定**（原先按文本正则 `pat.findall(text)`）。
    实测假阳性：`dependency_scanner.py` 新增的**注释**里描述了失败模式、
    写了 `create_subprocess_exec` 这个词 ⇒ 被正则数成"一处直连调用"
    （src 40 → 41 报红），而代码里**没有任何真实新增**。
    这正是 MEMORY 铁律 A5「**纯文本正则守卫把注释当代码**」的同型问题
    —— 与本文件同批修的 `TestSettingsNoGhost._collect_refs`（docstring 里的方法名被当成配置项）
    是同一类缺陷。AST 只看真实调用节点，注释与字符串天然不计入。
    """
    import ast as _ast

    def _count_calls(text: str) -> int:
        """数**真实**的直连调用节点（注释/字符串不计入）。"""
        try:
            tree = _ast.parse(text)
        except SyntaxError as _se:
            # 与 TestSettingsNoGhost 同口径：语法坏掉必须响亮，不许静默跳过
            # （跳过的文件里的直连调用会全部逃过守卫）。
            raise AssertionError(f"守卫无法解析文件（SyntaxError: {_se.msg}）") from _se
        n = 0
        for node in _ast.walk(tree):
            if not isinstance(node, _ast.Call) or not isinstance(node.func, _ast.Attribute):
                continue
            attr = node.func.attr
            if attr in ("create_subprocess_exec", "create_subprocess_shell"):
                n += 1
            elif (attr in ("run", "Popen", "check_output", "check_call", "call")
                  and isinstance(node.func.value, _ast.Name)
                  and node.func.value.id == "subprocess"):
                n += 1
        return n

    # ---- 行为性判据 ①②：先建「被 src/ 或 tests/ 引用」的脚本名集合 ----
    # 用 AST 找 import/字符串字面量都不够准（字符串里提到 ≠ 真正引用），
    # 这里取**可证伪的下界**：只要 src/ 或 tests/ 下任一 .py 的**文本内容**里
    # 出现过该脚本的 stem，就认为"可能被引用" ⇒ **从严**归类为真实工具脚本。
    # （宁可从严 —— 从严只会让约束更紧，不会放行。）
    total, per_file, src_total, scripts_total = 0, {}, 0, 0
    exempt_total, exempt_files = 0, {}
    for base, is_scripts in ((_SRC, False), (_ROOT / "scripts", True)):
        for p in base.rglob("*.py"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            n = _count_calls(text)
            if n:
                total += n
                rel = str(p.relative_to(_ROOT)).replace("\\", "/")
                per_file[rel] = n
                if is_scripts and p.name in _DEVTOOL_ALLOWLIST:
                    exempt_total += n
                    exempt_files[rel] = n
                elif is_scripts:
                    scripts_total += n
                else:
                    src_total += n

    assert total > 0, "扫描异常：一处直连都没找到，说明匹配规则失效"
    # 产品代码：额度分毫未松（40）。
    assert src_total <= _SRC_SUBPROCESS_BASELINE, (
        f"产品代码直连 subprocess 由基线 {_SRC_SUBPROCESS_BASELINE} 增长到 {src_total} —— "
        "直连即绕过 run_tool 的完整性校验/危险参数门禁/降级链/调用审计。\n"
        "请优先改走 core.tool_registry.run_tool；确需直连则在测试里显式抬升基线并说明理由。\n"
        f"当前分布 Top10: {sorted(per_file.items(), key=lambda x: -x[1])[:10]}")
    # ⚠️ 2026-10-11 补（扫描器全量审计发现）：`src/` 侧的**余量必须被显式声明**。
    #   背景：基线 40 / 实测 36 ⇒ 余量 4，而上面的 `<=` 是单向的
    #   ⇒ 抬基线不报警、36→40 区间的增长不可见（`scripts/` 侧同型缺口已由 R3 补锁）。
    #   这里**不照抄 `==`**：src 侧余量 4 是有意保留的（见 `_ALLOWED_SRC_MARGIN` 上方注释），
    #   直接 `== 36` 会让 src 侧零余量、挡住合理直连。
    #   ⇒ 改为锁「余量本身」：只能取 `_ALLOWED_SRC_MARGIN` 里显式声明过的值。
    _margin = _SRC_SUBPROCESS_BASELINE - src_total
    assert _margin in _ALLOWED_SRC_MARGIN, (
        f"src/ 直连 subprocess 的余量被改动：基线={_SRC_SUBPROCESS_BASELINE} "
        f"实测={src_total} 余量={_margin}，允许值={sorted(_ALLOWED_SRC_MARGIN)}\n"
        + (
            "  ⇒ 余量**变大**：有人抬了基线给自己放宽额度。"
            "确有理由就改 `_ALLOWED_SRC_MARGIN` 并在基线定义处写明为什么。\n"
            if _margin > max(_ALLOWED_SRC_MARGIN)
            else
            "  ⇒ 余量**变小**：已有新增直连（额度被吃掉）。"
            "要么改走 `core.tool_registry.run_tool`，要么把新增项登记清楚。\n"
        )
    )
    # scripts/：上限 = 实测值，余量 0（**阻止增量**是本守卫的本体口径）。
    assert scripts_total <= _SCRIPTS_SUBPROCESS_BASELINE, (
        f"scripts/ 下（豁免清单外）直连 subprocess 由 {_SCRIPTS_SUBPROCESS_BASELINE} "
        f"增长到 {scripts_total}（上限=实测值，余量 0）：\n"
        f"{sorted((k, v) for k, v in per_file.items() if k.startswith('scripts/') and k not in exempt_files)}\n"
        "⚠️ 豁免是**显式清单**（`_DEVTOOL_ALLOWLIST`，逐个文件名 + 理由），"
        "**改个文件名混不进来** —— 新脚本要么登记进清单并写理由，要么走本严格额度。"
    )
    # 豁免清单内的脚本：必须**确实存在**（防止清单里留着已删文件的幽灵条目，
    # 那会让"豁免"变成无法核对的暗账）。
    missing = [name for name in _DEVTOOL_ALLOWLIST
               if not (_ROOT / "scripts" / name).exists()]
    assert not missing, (
        f"_DEVTOOL_ALLOWLIST 里有不存在的文件（幽灵条目，豁免成了暗账）：{missing}\n"
        "文件删了请把条目一并移除。"
    )
    # 清单必须带理由（空理由 = 说不清为什么豁免 ⇒ 不许豁免）
    no_reason = [n for n, why in _DEVTOOL_ALLOWLIST.items() if not (why or "").strip()]
    assert not no_reason, f"_DEVTOOL_ALLOWLIST 里这些条目没写理由：{no_reason}"
    # ⚠️ 2026-10-11 补锁（GUARD_REPAIR R3）：`<=` 是**单向**的 ⇒ 抬基线本身不会红。
    #   只看上面那条，任何人把基线从 36 抬到 39/40，本守卫立刻**静默变绿**，
    #   而 36→40 区间的增长从此完全失去分辨力（那正是"悄悄多加了几个
    #   subprocess"最可能发生的区间）。
    #   本仓纪律是「分类/豁免余量设 0」（见 WORKBUDDY_PROTOCOL_20261008.md:65-71）
    #   ⇒ 基线必须**恰好等于**实测值；要放宽额度必须同时改这一行并写明理由。
    assert scripts_total == _SCRIPTS_SUBPROCESS_BASELINE, (
        f"额度线与实测值不一致：基线={_SCRIPTS_SUBPROCESS_BASELINE} 实测={scripts_total}\n"
        + (
            f"  ⇒ 实测**低于**基线 {_SCRIPTS_SUBPROCESS_BASELINE - scripts_total} 个："
            "额度被放宽了（余量不再是 0）。\n"
            "     要么把基线收紧到实测值，要么把新增脚本登记进 `_DEVTOOL_ALLOWLIST`"
            "（逐条写理由）并同时改这一行。"
            if scripts_total < _SCRIPTS_SUBPROCESS_BASELINE
            else f"  ⇒ 实测**高于**基线 {scripts_total - _SCRIPTS_SUBPROCESS_BASELINE} 个："
            "真回归（新脚本未登记）。\n"
            "     要么登记进 `_DEVTOOL_ALLOWLIST`（逐条写理由），要么按纪律压回额度内。"
        )
    )


def test_sandbox_status_reports_effective_backend():
    """沙箱状态必须**可查询且字段齐全**，如实反映"危险模式下是否真的隔离"。

    背景：`sandbox_enabled` 默认 True，但后端默认 `local`（= 无进程隔离，仅集中审计）；
    危险模式下 write/destructive 会默认改走 docker，而 docker 不可用时是**静默降级 local**
    —— 使用者极易误以为"危险模式有隔离"。故把真实状态做成可查询快照。
    """
    from vulnclaw.core.tool_governance import get_governance

    s = get_governance().sandbox_status()
    for key in ("enabled", "configured_backend", "dangerous_mode", "docker_sdk_available",
                "docker_daemon_reachable", "effective_for_write_destructive", "note"):
        assert key in s, f"sandbox_status 缺字段: {key}"
    assert s["effective_for_write_destructive"], "必须给出实际生效后端的结论"
    if (s["dangerous_mode"] == "allow" and s["configured_backend"] == "local"
            and s["docker_daemon_reachable"] is False):
        assert "降级" in s["effective_for_write_destructive"], (
            "危险模式 + docker 不可达时必须明确标注降级（不能让人误以为有隔离）")


def test_capability_chains_reference_declared_tools():
    """capabilities 候选链引用的工具，必须都在 tools 段声明过。"""
    dir_tools, d = _load_directory()
    caps = d.get("capabilities") or {}
    assert len(caps) >= 10, f"能力段解析异常: {len(caps)}"
    bad = {}
    for cap, spec in caps.items():
        for cand in (spec or {}).get("candidates") or []:
            if cand not in dir_tools:
                bad.setdefault(cap, []).append(cand)
    assert not bad, f"能力候选链引用了 tools 段未声明的工具: {bad}"


# ============================================================
# 6) 工具输出契约（2026-09-18）
# ============================================================
# 样本**全部来自实测真实输出**（第 62-65 轮逐工具核对 `工具名 -h` 与真实运行时采集），
# 不是凭想象写的。目的：工具升级导致输出格式变化时本组测试立刻红，
# 而不是等到线上出现"跑过了但零结果"—— 那正是 61-65 轮 15 个 bug 的共同症状。
_SAMPLES = {
    # nmap -oG - 的 grepable 行：closed / filtered 都会出现，**只有 open 算开放**
    "nmap": ("Host: 127.0.0.1 (localhost)\tStatus: Up\n"
             "Host: 127.0.0.1 (localhost)\tPorts: 80/closed/tcp//http///, "
             "135/open/tcp//msrpc///, 445/filtered/tcp//microsoft-ds///\n"),
    # rustscan -g：只列 open，格式 `host -> [p1,p2]`
    "rustscan": "127.0.0.1 -> [135,445]\n",
    # cdncheck -resp -nc：无 ANSI 色码，首行形如 `<host> [waf] [cloudflare]`
    "cdncheck": "www.cloudflare.com [waf] [cloudflare]\n",
}


def _fake_run_tool(tool: str):
    async def _run(name, args=None, timeout=None, extra_args=None, **kw):
        assert name == tool, f"契约样本只提供 {tool}，实际调用了 {name}"
        return {"success": True, "stdout": _SAMPLES[tool], "stderr": "", "returncode": 0}
    return _run


@pytest.mark.asyncio
async def test_nmap_grepable_contract_counts_only_open(monkeypatch):
    """nmap 契约：closed / filtered **不得**计入开放端口。

    历史 bug：原实现只取 `p.split("/")[0]` 完全不看 state
    → 把 closed 端口当开放，污染资产测绘并触发对不存在端口的服务探测。
    """
    from vulnclaw.modules import recon as R

    monkeypatch.setattr(R, "tool_available", lambda _n: True)
    monkeypatch.setattr(R, "run_tool", _fake_run_tool("nmap"))

    scanner = R.PortScanner()
    ports = await scanner._scan_with_nmap(["127.0.0.1"])
    assert ports == {135}, f"应只收 open 端口，实际: {ports}"


@pytest.mark.asyncio
async def test_rustscan_grepable_contract(monkeypatch):
    """rustscan 契约：`host -> [p1,p2]` 解析（-g 走 grepable 避开 ANSI 色码）。"""
    from vulnclaw.modules import recon as R

    monkeypatch.setattr(R, "tool_available", lambda _n: True)
    monkeypatch.setattr(R, "run_tool", _fake_run_tool("rustscan"))

    scanner = R.PortScanner()
    ports = await scanner._scan_with_rustscan(["127.0.0.1"])
    assert ports == {135, 445}, f"rustscan 解析结果异常: {ports}"


@pytest.mark.asyncio
async def test_cdncheck_contract_returns_tech_line(monkeypatch):
    """cdncheck 契约：`-resp -nc` 输出首行即 `<host> [waf] [技术名]`。

    历史 bug：`default_args` 曾写非法旗标 `-json`（实际只有 -j/-jsonl）
    → rc=2、每次失败 → CDN 检测从未生效；且不加 -resp 时只回显域名，
    会被上层当成"CDN 名称"。本契约同时锁住"有技术名"与"无 ANSI 码"。
    """
    from vulnclaw.modules import recon as R

    monkeypatch.setattr(R, "tool_available", lambda _n: True)
    monkeypatch.setattr(R, "run_tool", _fake_run_tool("cdncheck"))

    collector = R.EndpointCollector()
    info = await collector._detect_cdn("www.cloudflare.com")
    assert info == "www.cloudflare.com [waf] [cloudflare]", info
    assert "\x1b[" not in info, "输出不得带 ANSI 颜色码（会污染结构化字段与日志）"


def test_log_tool_state_distinguishes_empty_from_error():
    """三态语义契约：`empty`（成功但零输出）必须与 `error` 分开记录。

    背景：gau 依赖的公网归档服务不可达时是 **rc=0 + 空 stdout**，
    与"目标没有历史 URL"在调用方看来完全一样 → 曾把"没拿到"误当"目标干净"。
    ⚠️ 2026-10-15：原用例以 waybackurls 与 fff 作对照标本，两者均已退役
    （TOOLS_10_GAP.md §4/§7）⇒ 改用**仍在服役**的 gau（empty）与 cdncheck（ok）作标本，
    三态语义断言本身不变（这正是本用例要锁的契约，与被删工具无关）。
    """
    from vulnclaw.modules import recon as R

    c = R.EndpointCollector()
    c._log_tool_state("gau", "empty")
    c._log_tool_state("cdncheck", "error", "rc=1")
    c._log_tool_state("unfurl", "ok")
    c._log_tool_state("nope", "missing")

    st = c._tool_stats
    assert st["gau"]["state"] == "empty"
    assert st["cdncheck"]["state"] == "error" and st["cdncheck"]["detail"] == "rc=1"
    assert st["unfurl"]["state"] == "ok"
    assert st["nope"]["state"] == "missing"
    # empty 与 error 必须是两个不同状态（合并会掩盖"数据源不可达"）
    assert st["gau"]["state"] != st["cdncheck"]["state"]


# ---------------- 工具禁用清单（2026-09-19） ----------------
def test_tool_denylist_makes_tool_unavailable(monkeypatch):
    """`TOOL_DENYLIST` 命中的工具必须按"不可用/未配置"处理（大小写不敏感）。

    为什么：需要一个统一入口关掉"本环境不可达/零收益"的外置工具。收口点在
    `resolve_tool_path` / `load_tool_config`，因此 `tool_available` 与 `run_tool`
    口径必须一致。

    ⚠️ 2026-10-15：标本从已退役的 fff/gospider 换成**仍在治目里的**
    `cdncheck`（实测 thirdparty/cdncheck.exe，`tool_available` 为真）。
    这样"禁用 ⇒ 不可用"的对照才有意义：先证明它可用，再证明禁用后不可用。
    大小写不敏感改以**真实清单成员** `semgrep` 为标本（`SemGrep` 亦须命中）；
    未声明的名字（gospider）照样命中——该判定是纯字符串匹配，与声明无关。
    """
    from vulnclaw.core import tool_registry as _tr

    # 口径核对：cdncheck 未被禁用时确实是可用的（否则下面的 False 断言会假通过）
    monkeypatch.setattr(_tr.settings, "tool_denylist", "", raising=False)
    assert _tr.tool_available("cdncheck") is True
    assert _tr.load_tool_config("cdncheck") is not None

    monkeypatch.setattr(_tr.settings, "tool_denylist", "cdncheck, SemGrep ,gospider", raising=False)
    assert _tr.is_tool_denied("cdncheck") is True
    assert _tr.is_tool_denied("SemGrep") is True     # 大小写不敏感
    assert _tr.is_tool_denied("SEMGREP") is True     # 大小写不敏感
    assert _tr.is_tool_denied("gospider") is True    # 未声明的名字照样命中（纯字符串匹配）
    assert _tr.is_tool_denied("nuclei") is False
    # 收口点生效：解析不到路径 → tool_available 为 False、load_tool_config 为 None
    assert _tr.resolve_tool_path("cdncheck") is None
    assert _tr.tool_available("cdncheck") is False
    assert _tr.load_tool_config("cdncheck") is None


def test_tool_denylist_empty_keeps_old_behavior(monkeypatch):
    """清单为空时不得影响任何工具（零行为变更）。"""
    from vulnclaw.core import tool_registry as _tr

    monkeypatch.setattr(_tr.settings, "tool_denylist", "", raising=False)
    assert _tr.is_tool_denied("anything") is False


def test_intentionally_denied_matches_env_exactly():
    """⛔ `.env` 的 `TOOL_DENYLIST` 必须与 `INTENTIONALLY_DENIED` **精确同集**（2026-10-15）。

    为什么新增：`tests/test_env_selfcheck.py::test_each_denied_tool_has_stated_reason`
    只断言「表里的每个工具都在 `.env.example` 写了原因」（方向 A），
    **没有**断言反方向 —— 于是 `.env` 里新增一个禁用项、却漏写理由时，
    守卫仍是绿的（禁令悄悄生效、无人知道为什么，正是"禁止 ≠ 缺口"那条铁律要防的）。
    本次 TOOLS_10 重排（6 项 → 2 项）正是这种"集合变更"的典型场景，故把两个方向都锁死。

    本用例只做**配置层事实断言**（读 `.env` 原文 + 读表），不依赖 settings 单例的
    构造时机 —— 与 `test_nuclei_interactsh_registration_is_disabled` 的口径一致（那里记录了
    "运行期口径在 pytest 里稳定假红"的实测踩坑）。
    """
    env_text = (_ROOT / ".env").read_text(encoding="utf-8")
    m = re.search(r"^TOOL_DENYLIST=(.*)$", env_text, re.MULTILINE)
    assert m, "`.env` 里没有 TOOL_DENYLIST 这一行"
    env_denied = {x.strip().lower() for x in m.group(1).split(",") if x.strip()}
    documented = {k.lower() for k in INTENTIONALLY_DENIED}
    assert env_denied == documented, (
        "`.env` 的 TOOL_DENYLIST 与 INTENTIONALLY_DENIED 不同集：\n"
        f"  仅在 .env 里（漏写理由/漏登记）：{sorted(env_denied - documented)}\n"
        f"  仅在表里（已恢复启用却没删理由）：{sorted(documented - env_denied)}\n"
        "  ⇒ 两处必须同步改：禁用项要么写明「为什么」与「何时可恢复」，要么从清单移除。"
    )


def test_nuclei_interactsh_registration_is_disabled_in_real_env():
    """⛔ 真实 `.env` 里 nuclei 的 interactsh 注册必须关掉，且不许把客户端塞回 denylist。

    与 `tests/test_env_selfcheck.py::test_nuclei_interactsh_registration_is_disabled`
    同源同口径（那里的版本是权威，本用例是同一事实在**工具接线**守卫侧的冗余钉死）。

    2026-10-16 换判据：旧断言是「`interactsh-client` 必须在 TOOL_DENYLIST 里」，
    其前提已被推翻（2026-10-15 实测服务端可达；真根因是本仓 `core/oob_channel.py`
    的两个 bug，且**两个 bug 均已修复**）。
    真正的不变量是：
      (i) `.env` 有 `NUCLEI_NO_INTERACTSH=1` —— 2026-09-29 事故的**真实防线**
          （接线点 `modules/vuln_scanner/cve_nuclei.py` ⇒ `-no-interactsh`）；
      (ii) `TOOL_DENYLIST` **不含** `interactsh-client` —— 防有人无新证据地加回去
           （2026-10-16 复测公共 oast 服务器确实全部不可达，但那是「可执行但当前
            环境不可达」，空耗有界且自愈，见 `oob_channel.py:531-548` 熔断）。

    事故档案 docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md。
    """
    env_text = (_ROOT / ".env").read_text(encoding="utf-8")
    m_sw = re.search(r"^NUCLEI_NO_INTERACTSH\s*=\s*(\S+)\s*$", env_text, re.MULTILINE)
    assert m_sw, (
        "`.env` 缺少 NUCLEI_NO_INTERACTSH=1！\n"
        "  ⛔ 2026-09-29 事故：nuclei 启动即向境外 interactsh 注册，本环境不可达\n"
        "     ⇒ 卡死、**一个目标请求都不发**\n"
        "     （docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md）。"
    )
    assert m_sw.group(1).strip().lower() in {"1", "true", "yes", "on"}, (
        f"NUCLEI_NO_INTERACTSH={m_sw.group(1)!r} 不是开启值（应为 1/true/yes/on）"
    )
    m = re.search(r"^TOOL_DENYLIST=(.*)$", env_text, re.MULTILINE)
    assert m, "`.env` 里没有 TOOL_DENYLIST 这一行"
    denied = {x.strip().lower() for x in m.group(1).split(",") if x.strip()}
    assert "interactsh-client" not in denied, (
        f"interactsh-client 又出现在 TOOL_DENYLIST 里（当前：{sorted(denied)}）！\n"
        "  ⛔ 不该在这里：二进制可执行、两个真 bug 已修（`-ps` / kebab-case raw-request /\n"
        "     full-id 提取 token）、`OOB_INTERACTSH_SERVER` 支持自建服务器。\n"
        "     要重新禁用必须给出**新的实测证据**，不得沿用已被推翻的旧前提。"
    )


# ---------------- 基线响应契约（2026-09-19 生产实测修复） ----------------
def test_normal_responses_cache_never_written_as_dict():
    """`orchestrator._normal_responses` 的写入值必须是 `(status, text, headers)` 三元组。

    为什么：生产实测（coverage.json）——recon（`phases_recon.py:105/119`）与 dag
    （`executor.py:465`）曾写入 `{"status","text","headers"}` **dict**，而引擎按
    「tuple 或 aiohttp 响应对象」二态兼容，dict 属无人兜的第三态 ⇒ 9 个引擎整轮
    TypeError（该轮 48 次引擎运行中 12 次失败）、十余个引擎经 get_normal_text/status
    拿到**空基线**（守卫恒真/盲注分支静默关闭）。本守卫钉死写入形态防漂移。
    """
    import re as _re
    from pathlib import Path as _P

    root = _P(__file__).resolve().parents[1] / "src" / "vulnclaw"
    offenders = []
    for _f in root.rglob("*.py"):
        _txt = _f.read_text(encoding="utf-8", errors="ignore")
        for _m in _re.finditer(r"_normal_responses\[[^\]]*\]\s*=\s*\{", _txt):
            _ln = _txt[: _m.start()].count("\n") + 1
            offenders.append(f"{_f.name}:{_ln}")
    assert not offenders, f"_normal_responses 不得写入 dict（应为三元组）：{offenders}"


def test_engine_baseline_helpers_accept_dict_form():
    """引擎侧基线取值必须兼容 dict 形态（防"空基线"静默退化）。"""
    from types import SimpleNamespace

    from vulnclaw.engines import base as _base

    _stub = SimpleNamespace()
    _d = {"status": 200, "text": "<html>Hello</html>", "headers": {"X-Test": "1"}}
    assert _base.BaseEngine.get_normal_text(_stub, _d) == "<html>Hello</html>"
    assert _base.BaseEngine.get_normal_status(_stub, _d) == 200
    assert _base.BaseEngine.get_headers(_stub, _d).get("x-test") == "1"
    # tuple 形态行为保持不变
    assert _base.BaseEngine.get_normal_text(_stub, (200, "abc", {})) == "abc"
    assert _base.BaseEngine.get_normal_status(_stub, (404, "x", {})) == 404


# ============================================================
# 7) 危险闸门接线（G-03 / G-04 / G-05，2026-10-03）
# ============================================================
# 三条被这次修复钉死的 fail-open：
#   G-05 `DANGEROUS_OPS` 的键是**动作名**，闸门收到的是**工具名**，无映射 ⇒ 别名工具
#        （msf/metasploit/msfconsole/shell）实测 allowed=True；
#   G-04 `run_tool` 的唯一执行前拦截点对 `compliance` 零命中 ⇒ 合规模式管不到工具层；
#   G-03 sqlmap 的数据提取入口直连子进程，`require_approval`/`url_in_scope`/`run_tool`
#        零命中 ⇒ `--dump` 拖库不过任何闸门。
def test_danger_levels_derived_from_danger_guard():
    """工具分级表必须与 danger_guard 的画像表**同源**（禁止再各写一份）。"""
    from vulnclaw.core.danger_guard import TOOL_DANGER_PROFILES, tool_danger_level

    for name in TOOL_DANGER_PROFILES:
        assert tool_registry.grade_danger_op(name) == tool_danger_level(name), (
            f"{name} 的分级与 danger_guard 画像不一致（两处数据源又分叉了）")
    assert tool_registry.grade_danger_op("msf") == "destructive"
    assert tool_registry.grade_danger_op("curl") == "write"
    assert tool_registry.grade_danger_op("sqlmap") == "write"
    # 负控：只读工具仍是 read（合并数据源不得把它们误升级成"默认被拒"）
    for read_tool in ("nuclei", "EHole", "katana", "httpx", "nikto", "ffuf",
                      "unknown_tool_xyz", ""):
        assert tool_registry.grade_danger_op(read_tool) == "read", read_tool


def _force_tool_config(monkeypatch):
    """把 run_tool 的执行路径钉成"假执行"：不解析真实二进制、不起子进程，只记 level。

    注意 config 里必须带 `capabilities`：`_run_tool_impl` 对"自动发现且无能力指纹"的条目
    会先跑 `_probe_capabilities`（真 subprocess），失败后退到 `_raw_command`（**又是一次真
    子进程**）—— 在禁用了子进程的环境里会直接抛 WinError，用例就变成"测环境"而不是测闸门。
    """
    import sys as _sys

    cfg = {"executable": _sys.executable, "default_args": "", "timeout": 5,
           "output_format": "text", "output_file": False,
           "capabilities": {"json": False, "silent": False, "timeout": False,
                            "output_file": False, "probe": "-h"}}
    monkeypatch.setattr(tool_registry, "load_tool_config", lambda n: dict(cfg))
    monkeypatch.setattr(tool_registry, "_load_config_file", lambda p: {})
    monkeypatch.setattr(tool_registry, "resolve_configured_tool", lambda n, c: _sys.executable)
    levels: list = []

    async def _fake_sandbox(cmd, timeout, stdin_text=None, level="read", backend=None, env=None):
        levels.append(level)
        return (0, "MOCK-STDOUT", "")

    monkeypatch.setattr(tool_registry, "sandbox_run", _fake_sandbox)
    return levels


def test_run_tool_respects_compliance_mode(monkeypatch):
    """G-04：`run_tool` 的执行前拦截点必须感知 COMPLIANCE_MODE。

    关键在于"用户显式把 G5 分级门打开"（DANGER_LEVEL_WRITE_ALLOW=1 + DANGEROUS_MODE=allow）
    **也不能**绕过合规硬上限 —— 修复前这里对 `compliance` 零命中，形同虚设。
    """
    import asyncio as _aio

    from vulnclaw.config import settings as app_settings
    from vulnclaw.core.danger_guard import guard as _singleton

    levels = _force_tool_config(monkeypatch)
    monkeypatch.setattr(app_settings, "danger_level_write_allow", True)
    monkeypatch.setattr(app_settings, "dangerous_mode", "allow")

    _singleton.set_compliance(True)
    blocked = _aio.run(tool_registry.run_tool("curl", args=["-sS", "-i", "http://127.0.0.1:1/"]))
    assert blocked.get("guard_denied") is True, "合规模式下 write 级工具必须在执行前被拦"
    assert "COMPLIANCE_MODE" in str(blocked.get("error"))
    assert levels == [], "被拦时不得真起子进程"

    _singleton.set_compliance(False)
    allowed = _aio.run(tool_registry.run_tool("curl", args=["-sS", "-i", "http://127.0.0.1:1/"]))
    assert not allowed.get("guard_denied"), "合规模式关闭后不得继续拦截"
    assert levels == ["write"], f"放行后才允许进沙箱执行；result={allowed}"


def test_run_tool_read_level_tools_unaffected_by_compliance(monkeypatch):
    """负控：read 级工具（默认档正常扫描能力）在合规模式下**照旧执行**。

    这是"安全收紧不得打死正常扫描"的机械化保证 —— recon 的端口扫描/指纹/模板扫描
    全部走 read 级，若被合规模式拦掉，等于默认档产品不可用。
    """
    import asyncio as _aio

    from vulnclaw.config import settings as app_settings
    from vulnclaw.core.danger_guard import guard as _singleton

    levels = _force_tool_config(monkeypatch)
    monkeypatch.setattr(app_settings, "dangerous_mode", "deny")
    _singleton.set_compliance(True)
    for name in ("nuclei", "nmap", "EHole", "katana"):
        res = _aio.run(tool_registry.run_tool(name, args=["-u", "http://127.0.0.1:1/"]))
        assert not res.get("guard_denied"), f"{name} 是 read 级工具，不该被合规模式拦"
    assert levels == ["read"] * 4


def test_sqlmap_extraction_entries_all_gated():
    """G-03 机械化守卫：四个数据提取入口都必须过闸门，且**只有**它们过。

    - 入口清单与源码逐个比对 ⇒ 新增提取入口漏闸门立刻红；
    - `confirm` / `check_waf` / `generate_poc` 不得过闸门（否则 SQLi 检测链被自伤）。
    """
    import inspect

    from vulnclaw.deepsec import sqlmap_wrapper as _m

    assert set(_m.SQLMAP_DATA_EXTRACTION_ACTIONS) == {
        "extract_data", "extract", "enumerate_columns", "_extract_via_cli"}
    for name in _m.SQLMAP_DATA_EXTRACTION_ACTIONS:
        body = inspect.getsource(getattr(_m.SQLMapWrapper, name))
        assert "_gate_data_extraction" in body, f"{name} 未过 G-03 闸门（拖库入口漏门禁）"
    for name in ("confirm", "check_waf", "generate_poc"):
        body = inspect.getsource(getattr(_m.SQLMapWrapper, name))
        assert "_gate_data_extraction" not in body, (
            f"{name} 是验证/信息类动作，不应被数据提取闸门拦（会打死 SQLi 实锤能力）")


def test_sqlmap_data_extraction_blocked_in_compliance():
    """G-03：合规模式下 `extract` / `enumerate_columns` / 全量提取必须抛错。"""
    import asyncio as _aio

    from vulnclaw.deepsec.sqlmap_wrapper import (
        SQLMapWrapper,
        SqlmapDataExtractionBlocked,
        _gate_data_extraction,
    )
    from vulnclaw.core.danger_guard import guard as _singleton

    _singleton.set_compliance(True)
    wrapper = SQLMapWrapper(target="http://127.0.0.1:8080/x")

    async def _scenario():
        for name in ("extract", "enumerate_columns", "extract_data", "_extract_via_cli"):
            with pytest.raises(SqlmapDataExtractionBlocked):
                await getattr(wrapper, name)("http://127.0.0.1:8080/x?id=1", "id")

    _aio.run(_scenario())

    # 负控：验证类 `confirm` 不受此闸门（否则默认档 SQLi 实锤能力直接没了）
    wrapper2 = SQLMapWrapper(target="http://127.0.0.1:8080/x")
    wrapper2._get_sqlmap_path = lambda: ""      # 不起真实 sqlmap 子进程
    res = _aio.run(wrapper2.confirm("http://127.0.0.1:8080/x", "id"))
    assert isinstance(res, dict) and "confirmed" in res, "confirm 不得被数据提取闸门拦"

    # 未登记的动作名一律拒绝进闸门（防止新增入口"忘了登记"反而绕开）
    with pytest.raises(ValueError):
        _gate_data_extraction("check_waf", "http://127.0.0.1:8080/x")


def test_sqlmap_subprocess_entries_all_redirect_home():
    """仓库根污染守卫（2026-10-30 实测事故）：sqlmap 的**每个**子进程入口都必须传受控 env。

    根因链：sqlmap 的 home 在 Windows 解析为 %LOCALAPPDATA%\\sqlmap
    （thirdparty/sqlmap/lib/core/common.py:1612-1622），不可建时
    `_createHomeDirectories`（thirdparty/sqlmap/lib/core/option.py:1727）回退
    `tempfile.mkdtemp(prefix="sqlmaphistory"/"sqlmapoutput")` **落在 cwd**。
    事故当天根目录出现 60 个这样的空目录 —— 因为只有 `_extract_via_cli` 一个入口
    做了重定向，其余 5 个 `create_subprocess_exec` 全裸奔。

    守卫做法：AST 扫本文件的 `create_subprocess_exec` 调用点，逐个断言
    带 `env=` 且指向 `_subprocess_env()`。**新增入口忘了重定向立刻红**。
    """
    import ast
    from pathlib import Path

    from vulnclaw.deepsec import sqlmap_wrapper as _m

    src = Path(_m.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)

    calls = [n for n in ast.walk(tree)
             if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute)
             and n.func.attr == "create_subprocess_exec"]
    assert len(calls) >= 6, (
        f"预期 >=6 个 sqlmap 子进程入口，实际 {len(calls)} 个 —— "
        "删出入口请同步下调本断言，别让它悄悄变松"
    )

    # 两种写法都认可：
    #   `_extract_via_cli` → `**({"env": _sub_env} if _sub_env else {})`
    #   其余            → `**({"env": _subprocess_env()} or {})`
    # 故不硬解包结构，直接在 `env=` / `**` 表达式子树里找这两个名字。
    bad = []
    for call in calls:
        hits = set()
        for kw in call.keywords:
            if kw.arg == "env" or kw.arg is None:
                hits |= {n.id for n in ast.walk(kw.value) if isinstance(n, ast.Name)}
                hits |= {n.func.id for n in ast.walk(kw.value)
                         if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        if not hits & {"_subprocess_env", "_sub_env"}:
            bad.append(f"行 {call.lineno}: 未传受控 env")

    assert not bad, (
        "以下 sqlmap 子进程入口没做 HOME 重定向，会把 sqlmaphistory*/sqlmapoutput* "
        f"撒到仓库根：{bad}"
    )

    # 负控：helper 必须存在且接到受管的 cache 目录下（不是随便一个临时目录）
    env = _m._subprocess_env()
    assert env is not None and "HOME" in env, "_subprocess_env 必须返回带 HOME 的 dict"
    assert "sqlmap_home" in env["HOME"], (
        f"HOME 应落在受管目录 …/tmp/sqlmap_home，实际 {env['HOME']}"
    )


# ============================================================
# 7) 平台化改造守卫（2026-10-14）
# ============================================================
# 背景：用户目标「把扫描器做成平台 —— 工具不应固定名称，扩展性 + 稳定性两条
# 标准必须保证」。本轮把四处硬编码名表改成数据/约定驱动，本组守卫钉住
# **「扩展性真的成立」与「稳定性没有被牺牲」** 这两件事，而不是只钉实现细节。
#
# 全部为实测结论（不是假设）：
#   · 引擎：`engines/__init__.py` 曾用手写 import 汇总 `ENGINE_REGISTRY`，
#     与 `core/scanner.py::_do_load_engines` 的真·目录发现**双轨并行**，
#     靠人工同步维持等价（2026-09-16 因此出现「运行时 86 vs 注册表 83」）；
#   · 工具：`get_tool_path` / `resolve_tool_path` 永久缓存**负结果**，
#     运行期拷入新工具在进程内永不生效（必须重启），与"拷个二进制就能扩展"冲突；
#   · AI 层：`ai/tools.py` 的 12 项 `specs` 字面量是第四个硬编码名表，
#     治目声明 33 / 磁盘可用 31，**只有 12 个 AI 可调用**（19 个不可达）；
#   · 能力链 `resolve_capability` 只解析不派发，`builtin_fallback` 从不解析成函数。


def test_engine_registry_is_directory_discovered_not_handwired():
    """`ENGINE_REGISTRY` 必须是**目录发现**的产物（扩展性：加文件即注册）。

    这是本轮平台化改造的核心断言。反例（改造前）：注册表由
    `engines/__init__.py` 末尾 `globals()` 汇总手写 import 而来 ⇒
    **往 engines/ 丢一个 .py 不会注册**，必须同时手改 `__init__.py`。

    钉三件事：
      1. 发现模块的模块清单与"目录里真实存在的引擎模块"一致；
      2. `discover_engine_classes` 的结果与 `ENGINE_REGISTRY` **同源等价**
         （防止注册表偷偷退回手写清单）；
      3. 发现过程**不依赖 `engines/__init__.py` 的 import 行** ——
         用一个不在该文件 import 名单里的真实引擎做**反例探针**判定。
    """
    import vulnclaw.engines as engines_pkg
    from vulnclaw.engines import _discovery
    from vulnclaw.engines.base import BaseEngine

    # 1) 模块清单：包自身与基类不得被当作引擎模块，本模块自身也排除
    stems = _discovery.engine_module_names()
    assert stems, "引擎模块发现结果为空（扫描扩展性已失效）"
    assert stems == sorted(stems), "发现顺序必须稳定（sorted），否则注册表跨机不一致"
    for forbidden in ("__init__", "base", "_discovery"):
        assert forbidden not in stems, f"'{forbidden}' 不该被当作引擎模块加载"

    # 2) 与真身同源等价
    rediscovered, report = _discovery.discover_engine_classes(BaseEngine)
    assert set(rediscovered) == set(engines_pkg.ENGINE_REGISTRY), (
        "目录发现与 ENGINE_REGISTRY 不一致 —— 注册表不再由目录发现驱动")
    for name, cls in rediscovered.items():
        assert engines_pkg.ENGINE_REGISTRY[name] is cls, f"{name} 的类对象不同源"

    # 3) 反例探针：手写 import 名单**不再是注册的必要条件**。
    #    `engines/__init__.py` 的 `from . import _discovery` 是刻意保留的**门面**，
    #    但它与"某个类能否注册"无关 —— 用 report 口径证明：
    #    发现结果覆盖全部模块（discovered ≥ 注册数），且没有任何模块 failed。
    assert isinstance(report.get("discovered"), list) and report["discovered"], (
        "发现报告的 discovered 为空")
    assert report.get("failed") == [], (
        f"存在加载失败的引擎模块（注册表会静默少引擎）: {report.get('failed')}")
    assert len(report["discovered"]) >= len(rediscovered), (
        "discovered 数（含抽象类）不应少于注册数")


def test_engines_package_all_has_no_ghost_exports():
    """`vulnclaw.engines.__all__` 里每个名字都必须真的能取到（防幽灵导出）。

    事故背景：本轮为平台化把 `discover_engine_classes` / `engine_module_names`
    登记进 `__all__`，但最初**只登记、没有再导出** ⇒
    `from vulnclaw.engines import *` 后这两个名字取不到（幽灵导出）。
    本守卫按库的既有反模式（"声明了但取不到"）机械拦截。
    """
    import vulnclaw.engines as engines_pkg

    all_names = list(getattr(engines_pkg, "__all__", []) or [])
    assert all_names, "engines 包的 __all__ 解析为空"
    missing = sorted(n for n in all_names if not hasattr(engines_pkg, n))
    assert not missing, f"engines.__all__ 含取不到的名字（幽灵导出）: {missing}"

    # 通配导入必须能把注册表与平台 API 带出来（第三方扩展只依赖这一层契约）
    ns: dict = {}
    exec("from vulnclaw.engines import *", ns)  # noqa: S102 - 守卫用途，来源固定
    for required in ("ENGINE_REGISTRY", "get_engine_class", "engine_names",
                     "discover_engine_classes", "engine_module_names"):
        assert required in ns, f"通配导入后 '{required}' 不可达（平台 API 契约破了）"


def test_tool_path_caches_are_invalidated_by_directory_change(monkeypatch):
    """工具路径缓存必须按**目录指纹**失效 —— 否则运行期新增工具进程内永不生效。

    真实缺陷（本轮修）：`_TOOL_CACHE`（`core/utils.py`）与 `_PATH_CACHE`
    （`core/tool_registry.py`）都是**永久缓存且记住 None** ⇒ 往 `thirdparty/`
    拷入二进制后，同一进程内 `get_tool_path`/`tool_available` 仍返回假，
    必须重启才可见。这与"拷一个二进制 + 一条 YAML 就能扩展"的平台目标直接冲突，
    也让 `tool_available` 的门禁在长跑进程里系统性说谎。

    判定方式：**把指纹伪造成过期值**，再调一次解析 —— 缓存必须被清空。
    这比断言"存在某个常量"更结实：它钉的是**行为**。
    """
    from vulnclaw.core import utils as _u
    from vulnclaw.core import tool_registry as _tr

    # 前提：两处都持有普通 dict 缓存（结构断言，防被换成不可清除的对象）
    assert isinstance(_u._TOOL_CACHE, dict)
    assert isinstance(_tr._PATH_CACHE, dict)

    # 指纹函数必须存在且确定性（同一状态两次调用结果相同）
    fp1 = _u.tool_env_fingerprint()
    fp2 = _u.tool_env_fingerprint()
    assert fp1 == fp2, "tool_env_fingerprint 不确定（会导致缓存每调用一次就清空）"

    # ---- utils 侧：伪造过期指纹 ⇒ 缓存被清 ----
    monkeypatch.setattr(_u, "_TOOL_CACHE_STAMP", ("stale", "stale"), raising=False)
    _u._TOOL_CACHE["__platform_probe__"] = "sentinel"
    _u.get_tool_path("definitely-not-a-real-tool-zzz")
    assert "__platform_probe__" not in _u._TOOL_CACHE, (
        "工具目录指纹变化后 _TOOL_CACHE 未被清空（运行期新增工具不可见）")
    assert _u._TOOL_CACHE_STAMP == fp1, "指纹未在失效后被更新为当前值"

    # ---- tool_registry 侧：同上（utils 侧失效不够，None 会被钉进 _PATH_CACHE）----
    monkeypatch.setattr(_tr, "_PATH_CACHE_STAMP", ("stale", "stale"), raising=False)
    _tr._PATH_CACHE["__platform_probe__"] = None
    _tr.resolve_tool_path("definitely-not-a-real-tool-zzz")
    assert "__platform_probe__" not in _tr._PATH_CACHE, (
        "工具目录指纹变化后 _PATH_CACHE 未被清空"
        "（get_tool_path 已能解析，这里仍命中旧的 None ⇒ tool_available 恒假）")
    assert _tr._PATH_CACHE_STAMP == fp1, "指纹未在失效后被更新为当前值"


def test_port_backend_reflection_extension_point():
    """端口扫描后端必须能靠**命名约定**扩展（不写死任何第三方工具名）。

    改造前 `_scan_with` 是 `if name == "rustscan" / "nmap" / "fscan"` 的硬编码
    分支链 + `return set()` 兜底 ⇒ 新增后端只加声明不出现效果，静默返回空集
    （"执行成功但解析为空"的假结果，比不降级更糟）。

    钉三件事：
      1. 既有三个后端仍可解析（行为兼容，守卫 `test_fscan_integration` 的锚点）；
      2. 某名字**无解析器**时返回 None（调用方据此跳过，不让假结果产生）；
      3. 子类只要加一个 `_scan_with_<名字>` 方法即**自动**进入调度（扩展性）；
         且名字做字符白名单校验（`__init__` / `__class__` 之类进不来）。
    """
    from vulnclaw.modules.recon import PortScanner

    scanner = PortScanner.__new__(PortScanner)   # 不起网络/不跑 __init__

    # 1) 既有后端行为兼容
    for name, expected in (("rustscan", "_scan_with_rustscan"),
                           ("nmap", "_scan_with_nmap"),
                           ("fscan", "_scan_with_fscan")):
        assert scanner._port_parser_for(name) == expected, f"{name} 解析器丢失"
    assert set(PortScanner._PORT_BACKENDS) == {"rustscan", "nmap", "fscan"}, (
        "_PORT_BACKENDS 是既有守卫与文档的锚点，必须保留且含三个后端")
    assert set(PortScanner._PORT_BACKENDS) <= set(PortScanner._PORT_BACKEND_METHODS), (
        "_PORT_BACKENDS 必须由 _PORT_BACKEND_METHODS 派生（单一真相源）")

    # 2) 无解析器 / 恶意名字一律 None（fail-closed，不产生假结果）
    for bad in ("naabu", "", "__init__", "__class__", "1bad", "has space", None):
        assert scanner._port_parser_for(bad) is None, f"{bad!r} 不该解析出解析器"

    # 3) 决定性：反射扩展点
    class _ExtendedScanner(PortScanner):
        async def _scan_with_masscan(self, hosts):   # 新后端，未登记任何清单
            return {4444}

    ext = _ExtendedScanner.__new__(_ExtendedScanner)
    assert ext._port_parser_for("masscan") == "_scan_with_masscan", (
        "反射扩展点失效：加一个 _scan_with_<名字> 方法不能自动进入调度")
    assert PortScanner._PORT_BACKENDS == ("rustscan", "nmap", "fscan"), (
        "基类的后端清单被子类污染了（应只由显式表派生）")


def test_capability_dispatch_skips_candidates_without_handler(monkeypatch):
    """能力链派发：**无处理函数的候选不得被调度**，且跳过理由是显式的。

    设计依据（`danger_guard`/治目两处注释同一结论）：调度无解析器的能力候选
    会得到"执行成功但解析为空"的假结果 ⇒ 静默漏报，比不降级更糟。
    故派发层默认 `require_handler=True`，并必须把**为什么跳过**返回给调用方
    （改造前 `resolve_capability` 只解析不派发，跳过理由完全不可见）。

    ⚠️ 候选来源只有 `explicit` 与治理能力链两个 —— **注册处理函数本身不会让
    某个名字变成候选**（这是本守卫第一次写错的地方：以为注册即入候选，
    结果 order 恒为空）。故此处把治理链打桩成可控候选。
    """
    import asyncio

    from vulnclaw.core import capability_dispatch as cd

    # 注册表语义：注册/查询/注销
    def _dummy(hosts):          # noqa: ANN001 - 探针
        return {80}

    cd.register_handler("port_scan", "__guard_probe__", _dummy)
    try:
        assert "__guard_probe__" in cd.registered_handlers("port_scan")
        assert cd.handler_for("port_scan", "__guard_probe__") is _dummy
        # 参数校验 fail-fast（配置错误要立刻暴露，不静默）
        with pytest.raises(ValueError):
            cd.register_handler("", "x", _dummy)
        with pytest.raises(TypeError):
            cd.register_handler("port_scan", "x", "not-callable")
    finally:
        cd.unregister_handler("port_scan", "__guard_probe__")
    assert "__guard_probe__" not in cd.registered_handlers("port_scan")

    # 候选来源只有两个：`explicit` 与治理能力链 —— **注册处理函数本身不会
    # 让名字变成候选**。故这里把治理链打桩成可控候选，才能测准顺序与降级。
    class _FakeGov:
        def __init__(self, tools):
            self._tools = tools

        def resolve_capability(self, _cap):
            return [{"tool": t, "usable": True, "available": True, "healthy": True}
                    for t in self._tools]

    def _patch_chain(monkeypatch, tools):
        from vulnclaw.core import tool_governance as tg
        monkeypatch.setattr(tg, "get_governance", lambda *_a, **_k: _FakeGov(tools))

    # 未注册处理函数的候选：一律不进调度，且带显式理由
    _patch_chain(monkeypatch, ["nmap", "rustscan"])
    order, skipped = cd.ordered_candidates("port_scan", handler_probe=lambda _n: False)
    assert order == [], f"无解析器的候选被调度了（会产生假结果）: {order}"
    assert {s["reason"] for s in skipped} == {"no_handler"}, skipped
    assert {s["tool"] for s in skipped} == {"nmap", "rustscan"}, (
        "跳过候选必须逐个列出（否则静默消失，无法诊断）")

    # 谓词/取值器两种形态都必须被 bool() 归一
    # （历史 bug：`probe(key) is not None` 使谓词返回 False 时也放行 ⇒ 4/4 全通过）
    order2, _ = cd.ordered_candidates("port_scan", handler_probe=lambda n: n == "nmap")
    assert order2 == ["nmap"], f"handler_probe 谓词语义失效（应只放行 nmap）: {order2}"

    # 全空必须 fail-soft：不抛异常，返回假值
    outcome = asyncio.run(cd.dispatch("port_scan", handler_probe=lambda _n: False))
    assert not outcome, "无候选可派发时应返回假值而不是抛异常"
    assert outcome.tool == "" and outcome.value is None

    # 单候选崩溃必须降级下一候选，绝不冒泡
    def _boom(**_kw):
        raise RuntimeError("模拟后端崩溃")

    def _ok(**_kw):
        return {80}

    cd.register_handler("port_scan", "__guard_boom__", _boom)
    cd.register_handler("port_scan", "__guard_ok__", _ok)
    _patch_chain(monkeypatch, ["__guard_boom__", "__guard_ok__"])
    try:
        order3, _ = cd.ordered_candidates("port_scan")
        assert sorted(order3) == ["__guard_boom__", "__guard_ok__"], order3
        got = asyncio.run(cd.dispatch("port_scan"))
        assert bool(got) and got.value == {80}, "崩溃候选未降级到下一候选"
        reasons = {t[0]: (t[1], t[2]) for t in got.trace}
        assert reasons["__guard_boom__"][0] is False, "崩溃候选必须记为失败"
        assert got.tool == "__guard_ok__", f"胜出者应为 ok，实际 {got.tool}"
    finally:
        cd.unregister_handler("port_scan", "__guard_boom__")
        cd.unregister_handler("port_scan", "__guard_ok__")

    # 治理层整体不可用：不抛异常，退化到"只有显式候选"（调用方走内置兜底）
    from vulnclaw.core import tool_governance as tg2

    def _explode(*_a, **_k):
        raise RuntimeError("治理目录损坏")

    monkeypatch.setattr(tg2, "get_governance", _explode)
    assert cd.ordered_candidates("port_scan") == ([], []), (
        "治理层异常时抛了异常（应 fail-soft 返回空，让调用方走内置兜底）")

    # 未知能力名：空结果而非异常
    monkeypatch.undo()
    assert cd.ordered_candidates("__no_such_capability__") == ([], [])


def test_data_driven_ai_registry_respects_denylist(tmp_path, monkeypatch):
    """AI 层数据驱动注册：**必须走 deny-list 收口点**，且不得覆盖内置清单。

    真实缺陷（本轮引入并已修）：最初用 `utils.get_tool_path` 做可用性判定，
    而它**不查 `TOOL_DENYLIST`**（单一收口点在 `tool_registry.resolve_tool_path`
    / `load_tool_config`）⇒ `interactsh-client` 这类被显式关闭的工具被注册进 AI
    清单，LLM 选中后 `run_tool` 在解析阶段
    就失败成"未找到工具"（`is_tool_denied` 文档串要避免的"每轮白等"）。
    （2026-10-15：原文另举 gospider/waybackrobots 两例，二者已退役删除
     —— TOOLS_10_GAP.md §5/§6；`interactsh-client` 仍在清单里，例子保留。）

    本守卫用一个**临时 YAML** 造两个假工具做真判定，不依赖本机装了什么。
    """
    yaml = pytest.importorskip("yaml")
    import vulnclaw.ai.tools as aitools
    from vulnclaw.core import tool_registry

    fake_yaml = tmp_path / "tools.yaml"
    fake_yaml.write_text(yaml.safe_dump({
        "tools": {
            "__guard_allowed__": {"ai_args": ["-u", "{url}"], "timeout": 30},
            "__guard_denied__": {"ai_args": ["-u", "{url}"], "timeout": 30},
            "__guard_no_aiargs__": {"timeout": 30},   # 无 ai_args ⇒ 不注册
            "__guard_bad_aiargs__": {"ai_args": "not-a-list"},  # 非法 ⇒ 跳过
        }
    }, allow_unicode=True), encoding="utf-8")

    monkeypatch.setattr(tool_registry, "TOOLS_CONFIG_PATH", fake_yaml)
    # denied 那个模拟被 TOOL_DENYLIST 命中（收口点返回不可用）
    monkeypatch.setattr(
        tool_registry, "tool_available",
        lambda n: n != "__guard_denied__")

    snapshot = dict(aitools.TOOL_REGISTRY)
    try:
        added = aitools._register_data_driven_tools()
        assert added == 1, f"应只注册 1 个合法工具（其余被各自理由跳过），实际 {added}"
        assert "__guard_allowed__" in aitools.TOOL_REGISTRY, "合法工具未被注册"
        assert "__guard_denied__" not in aitools.TOOL_REGISTRY, (
            "deny-list 里的工具被注册进 AI 清单（可用性判定绕过了 is_tool_denied 收口点）")
        assert "__guard_no_aiargs__" not in aitools.TOOL_REGISTRY, "无 ai_args 不该注册"
        assert "__guard_bad_aiargs__" not in aitools.TOOL_REGISTRY, "非法 ai_args 不该注册"
    finally:
        aitools.TOOL_REGISTRY.clear()
        aitools.TOOL_REGISTRY.update(snapshot)

    # 稳定性契约：内置 12 项 specs 必须保留（AST 守卫按名提取它），
    # 且数据驱动层是**追加**语义 —— 不得覆盖已注册名字。
    from vulnclaw.ai import tools as _at
    src = (__import__("pathlib").Path(_at.__file__)).read_text(encoding="utf-8")
    assert "_register_data_driven_tools" in src
    assert "_register_cli_tools() + _register_data_driven_tools()" in src, (
        "数据驱动注册未接线到 import 期（新工具必须零 Python 编辑即可用）")
    # 可用性判定必须走 tool_available，不得退回 get_tool_path（绕过 deny-list）
    body = src.split("def _register_data_driven_tools()")[1].split("\ndef ")[0]
    assert "tool_available(" in body, "数据驱动注册未使用 tool_available 做门禁"
    assert "get_tool_path(" not in body, (
        "数据驱动注册退回 get_tool_path（不查 TOOL_DENYLIST ⇒ 被关闭的工具会被注册）")


# ============================================================
# 2) 工具子进程不得污染仓库根（2026-10-15）
# ============================================================
# 实测缺陷：外部工具子进程把产物写进仓库根，`tests/test_layout_guard.py::test_root_is_clean`
# 变红。三条独立通路，缺一条守卫就会静默回归：
#   A. fscan 的 `-o` 默认是 `result.txt`，配合 `-f json` 变成 `result.json`；AI 层
#      `_build_ai_args` 只替换 `{url}`/`{host}`、从不给输出路径 ⇒ 仓库根生成 result.json
#      （生产路径 `modules/recon.py::_scan_with_fscan` 一直显式传 `-o`，故只有 AI 层漏）。
#   B. `asyncio.create_subprocess_exec` 不带 `cwd=` ⇒ 子进程继承父进程当前目录（= 仓库根），
#      任何"按相对路径写产物"的工具都把文件丢进仓库根。
#   C. 只有 `bootstrap.py` / `scan_main.py` 两个入口钉 `HOME`，经 MCP/测试/脚本调用时
#      `HOME` 缺失（本机实测 None）⇒ Go 工具把空 HOME 拼成相对路径 `.config/<tool>`。
# 另加根因守卫：`tempfile.gettempdir()` 本机对 Python 子进程不可写（%TEMP% 权限），
# tempfile 逐个候选探测失败后**回退到 CWD**（= 仓库根）⇒ 全仓 tempfile 调用点
# （nikto 输出 / oob_hits / ffuf 字典 …）都把仓库根当临时目录。`settings.py` 已显式
# 把 `tempfile.tempdir` 与 `TMP_DIR` 钉到 `_runtime_cache/tmp`，此处锁住它。


def test_tempfile_never_falls_back_to_repo_root():
    """根因守卫：临时目录必须是 `_runtime_cache` 内，绝不能是仓库根。

    为什么：`tempfile.gettempdir()` 在本机对 Python 子进程不可写时**静默回退到 CWD**
    （实测 `tempfile._candidate_tempdir_list()` 的最后一个候选就是仓库根），
    于是 `mkdtemp`/`mkstemp`/`NamedTemporaryFile` 全部把仓库根当临时目录，
    生成的路径又常被当作工具子进程的 `-o` 目标 ⇒ 工具产物直接落进仓库根。

    ⚠️ 判定必须包含**静态源码断言 + 独立子进程**两层，缺一不可：
    `tests/conftest.py` 也在顶部钉了 `tempfile.tempdir`（pytest 自身全局捕获会在
    conftest 之后、项目 import 之前建临时文件）。若只断言"当前进程的 gettempdir()"，
    那么把 `config/settings.py` 里的钉扎删掉，本用例**照样绿**（实测踩到）——
    守卫被 conftest 掩盖成橡皮章。子进程 `-c` 不加载 conftest，故只有真正写在
    `settings.py` 里的钉扎才能让它通过。
    """
    import subprocess
    import sys
    import tempfile
    from pathlib import Path

    from vulnclaw.config.settings import PROJECT_CACHE_DIR, TMP_DIR

    root = Path(__file__).resolve().parents[1]
    cache = Path(PROJECT_CACHE_DIR)

    assert Path(tempfile.gettempdir()) != root, (
        f"tempfile.gettempdir() 回退到仓库根（{root}）—— 临时文件会污染仓库根")
    assert Path(tempfile.gettempdir()).is_relative_to(cache), (
        f"tempfile.gettempdir() 不在 _runtime_cache 内: {tempfile.gettempdir()}")
    assert Path(TMP_DIR).is_relative_to(cache), (
        f"TMP_DIR 不在 _runtime_cache 内: {TMP_DIR}")

    # 动态确认：真建一个临时目录，必须落在 _runtime_cache 内
    probe = Path(tempfile.mkdtemp(prefix="__guard_tmpfallback__"))
    try:
        assert probe.is_relative_to(cache), f"mkdtemp 落在仓库根: {probe}"
    finally:
        import shutil
        shutil.rmtree(probe, ignore_errors=True)

    # ① 静态：钉扎必须写在 config/settings.py 里（不能被 conftest 代劳）
    settings_src = (root / "src" / "vulnclaw" / "config" / "settings.py").read_text(
        encoding="utf-8")
    assert "tempfile.tempdir = " in settings_src, (
        "config/settings.py 未把 tempfile.tempdir 钉到 _runtime_cache/tmp ⇒ "
        "本机 %TEMP% 不可写时全仓 tempfile 调用点会把仓库根当临时目录")

    # ② 独立子进程（**不加载 conftest**）：只有 settings.py 里真的钉了才会通过
    code = (
        "import tempfile;"
        "import vulnclaw.config.settings;"  # 触发 settings.py 的钉扎
        "print(tempfile.gettempdir())"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", code],
        # stdin=DEVNULL：pytest capture 下 std 句柄失效（WinError 6 根因）
        cwd=str(root), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180,
        encoding="utf-8", errors="replace",
    )
    assert proc.returncode == 0, f"子进程导入失败: {proc.stderr[:500]}"
    child_dir = Path(proc.stdout.strip().splitlines()[-1])
    assert child_dir.is_relative_to(cache), (
        f"独立子进程的 tempfile.gettempdir() 不在 _runtime_cache 内: {child_dir}\n"
        "（说明钉扎只在 conftest.py 里、没写进 config/settings.py ⇒ 生产路径仍会污染仓库根）")


def test_tool_subprocesses_get_scratch_cwd_and_pinned_home(monkeypatch):
    """Vector B 动态守卫：子进程必须拿到 `_runtime_cache` 下的 cwd，且 HOME/USERPROFILE 被钉。

    判定方式是**真的拦下 create_subprocess_exec 的 kwargs**（不是静态扫源码），
    并且刻意把父进程的 HOME/USERPROFILE 删掉 —— 复现"经非入口路径调用"的真实场景。
    去掉 `cwd=`/env 钉扎后本用例必红。
    """
    import asyncio
    import sys
    from pathlib import Path

    from vulnclaw.core import tool_registry as _tr

    root = Path(__file__).resolve().parents[1]
    captured = {}

    class _FakeProc:
        returncode = 0
        pid = 999999

        async def communicate(self, *a, **k):
            return b"", b""

        def kill(self):  # pragma: no cover
            pass

        async def wait(self):
            return 0

    async def _fake_exec(*a, **k):
        captured["argv"] = list(a)
        captured.update(k)
        return _FakeProc()

    # 复现真实缺陷场景：HOME/USERPROFILE 在父环境里缺失
    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.delenv("USERPROFILE", raising=False)
    monkeypatch.setattr(_tr.asyncio, "create_subprocess_exec", _fake_exec)

    asyncio.new_event_loop().run_until_complete(
        _tr._sandbox_local([sys.executable, "-c", "pass"], 30, None)
    )

    assert "cwd" in captured, (
        "_sandbox_local 未传 cwd= ⇒ 子进程继承仓库根为工作目录，工具相对路径产物会污染仓库根")
    cwd = captured["cwd"]
    assert cwd, "cwd= 为空"
    assert Path(cwd).is_dir(), f"cwd= 指向的目录不存在: {cwd}"
    assert Path(cwd).resolve() != root.resolve(), f"cwd= 仍是仓库根: {cwd}"
    assert Path(cwd).resolve().is_relative_to(root / "_runtime_cache"), (
        f"cwd= 不在 _runtime_cache 下: {cwd}")

    child_env = captured.get("env")
    assert isinstance(child_env, dict), (
        "_sandbox_local 未传 env= ⇒ HOME 缺失时 Go 工具把 .config/<tool> 建进仓库根")
    assert child_env.get("HOME"), f"子进程 HOME 未钉扎: {child_env.get('HOME')!r}"
    assert child_env.get("USERPROFILE"), "子进程 USERPROFILE 未钉扎"
    for _key in ("HOME", "USERPROFILE", "NUCLEI_CONFIG_DIR", "UNCOVER_CONFIG_DIR",
                 "TEMP", "TMP", "TMPDIR"):
        assert child_env.get(_key), f"子进程 {_key} 未钉扎"
        assert Path(child_env[_key]).is_absolute(), f"{_key} 不是绝对路径: {child_env[_key]}"


def test_sandbox_local_pins_cwd_in_source():
    """静态守卫：`_sandbox_local` 的启动调用必须带 `cwd=`（防被"简化"掉）。"""
    from pathlib import Path

    src = (Path(tool_registry.__file__)).read_text(encoding="utf-8")
    body = src.split("async def _sandbox_local(")[1].split("\nasync def ")[0]
    assert "cwd=" in body, "_sandbox_local 的 create_subprocess_exec 未传 cwd="
    assert "_tool_scratch_cwd()" in body, "_sandbox_local 未使用统一的 scratch cwd 助手"
    assert "_tool_child_env(" in body, "_sandbox_local 未使用统一的子进程环境助手"


def test_ai_tool_builder_supplies_output_path_when_output_file_declared(tmp_path, monkeypatch):
    """Vector A 守卫：`output_file: true` 的工具，AI 层 builder 必须补 `-o <TMP_DIR 绝对路径>`。

    实测缺陷：fscan 的 `-o` 默认 `result.txt`，配 `-f json` 就是 `result.json`；
    AI 层从不给输出路径 ⇒ 仓库根生成 result.json。生产路径（recon）一直显式传 `-o`，
    所以守卫必须覆盖**数据驱动注册**这条通路。
    """
    yaml = pytest.importorskip("yaml")
    from pathlib import Path

    import vulnclaw.ai.tools as aitools
    from vulnclaw.core.settings import TMP_DIR

    fake_yaml = tmp_path / "tools.yaml"
    fake_yaml.write_text(yaml.safe_dump({
        "tools": {
            # 有 output_file ⇒ 必须补 -o
            "__guard_outfile__": {
                "ai_args": ["-h", "{host}"], "timeout": 30, "output_file": True},
            # 无 output_file ⇒ 不得补 -o
            "__guard_nooutfile__": {"ai_args": ["-u", "{url}"], "timeout": 30},
            # 调用方自带 -o ⇒ 不得重复补
            "__guard_useroutfile__": {
                "ai_args": ["-h", "{host}", "-o", "mine.json"],
                "timeout": 30, "output_file": True},
        }
    }, allow_unicode=True), encoding="utf-8")

    monkeypatch.setattr(tool_registry, "TOOLS_CONFIG_PATH", fake_yaml)
    monkeypatch.setattr(tool_registry, "tool_available", lambda n: True)

    snapshot = dict(aitools.TOOL_REGISTRY)
    try:
        aitools._register_data_driven_tools()

        with_out = aitools.TOOL_REGISTRY["__guard_outfile__"]._arg_builder(
            "http://example.com", None)
        assert "-o" in with_out, (
            f"output_file: true 的工具未补 -o ⇒ 产物写进子进程当前目录: {with_out}")
        _path = with_out[with_out.index("-o") + 1]
        assert os.path.isabs(_path), f"-o 目标不是绝对路径: {_path}"
        assert _path.startswith(str(TMP_DIR)), f"-o 目标不在 TMP_DIR 下: {_path}"
        assert Path(_path).parent != Path(__file__).resolve().parents[1], (
            "-o 目标落在仓库根")

        without_out = aitools.TOOL_REGISTRY["__guard_nooutfile__"]._arg_builder(
            "http://example.com", None)
        assert "-o" not in without_out, (
            f"未声明 output_file 却注入了 -o（破坏既有工具参数）: {without_out}")

        user_out = aitools.TOOL_REGISTRY["__guard_useroutfile__"]._arg_builder(
            "http://example.com", None)
        assert user_out.count("-o") == 1, (
            f"调用方自带的 -o 被重复注入: {user_out}")
    finally:
        aitools.TOOL_REGISTRY.clear()
        aitools.TOOL_REGISTRY.update(snapshot)

# ---------------- 基线缓存时间戳契约（D1/D2 修复守卫） ----------------
def test_normal_responses_writes_always_carry_ts():
    """写入 orchestrator._normal_responses 的每一处都必须同时打上时间戳。

    背景（D1/D2 生产实测）：`_normal_responses` 与 `_normal_responses_ts` 是两个独立 dict，
    声明只有一处，写入点却有 4 处（phases_executor / phases_recon ×2 / dag.executor），
    而只有 `_fetch_normal_response` 同时写了 ts ⇒ 其余写入的条目 ts 恒缺省 0.0 ⇒
    读侧 `age = now - 0.0 ≈ 1.79e9` 恒 > ttl(300s) ⇒ 每轮都判「♻️ 基线过期」并重新
    拉取同一 URL（生产日志 1086 条 stale / 466 条正常，age=1792445435s）。

    本守卫钉死「写入必须带 ts」，形式为二者之一：
      ① 紧邻写 `_normal_responses_ts[...] = ...`；
      ② 走统一写入口 `_cache_normal_response(...)`（由它保证 ts）。

    同时覆盖 dag/executor 的别名写法（`normal_cache[...]`，同一 dict 的局部变量）。
    """
    import re as _re
    from pathlib import Path as _P

    root = _P(__file__).resolve().parents[1] / "src" / "vulnclaw"
    write_re = _re.compile(r"(_normal_responses|normal_cache)\[[^\]\n]+\]\s*=\s*(?!\{)")
    offenders = []
    for _f in root.rglob("*.py"):
        _txt = _f.read_text(encoding="utf-8", errors="ignore")
        for _m in write_re.finditer(_txt):
            _ln = _txt[: _m.start()].count("\n") + 1
            _window = _txt[_m.start(): _m.start() + 400]
            # 接受三种写法：直写 ts dict、getattr 别名写同一个 dict、以及统一写入口。
            if (
                "_normal_responses_ts" not in _window
                and "ts_map[" not in _window
                and "_cache_normal_response(" not in _window
            ):
                offenders.append(f"{_f.name}:{_ln}")
    assert not offenders, (
        f"写入基线缓存但没打时间戳（⇒ 永久 stale，每轮重复拉取）: {offenders}"
    )


def test_unusable_baseline_cache_never_stores_body():
    """D1/D2 负缓存只允许存「时间标记」，不得把非 200 响应体塞进基线容器。

    硬约束：`engines/base.py::has_response_diff` 对非 200 基线没有分支（空基线返回
    (False, 0.0)），一旦负缓存把 404 响应体当基线喂进去，就会按长度差算出巨大
    `length_diff` ⇒ 全站误判「疑似」。所以负缓存只能记「多久之前试过」。
    """
    import re as _re
    from pathlib import Path as _P

    root = _P(__file__).resolve().parents[1] / "src" / "vulnclaw"
    bad = []
    for _f in root.rglob("*.py"):
        _txt = _f.read_text(encoding="utf-8", errors="ignore")
        for _m in _re.finditer(r"_normal_responses_unusable\[[^\]\n]+\]\s*=\s*(?!\{)", _txt):
            _ln = _txt[: _m.start()].count("\n") + 1
            _eol = _txt.find("\n", _m.end())
            _rhs = _txt[_m.end(): _eol if _eol > 0 else len(_txt)]
            if not _re.search(r"time\(\)|_ts", _rhs):
                bad.append(f"{_f.name}:{_ln}: {_rhs.strip()[:60]}")
    assert not bad, f"基线负缓存只能记时间标记，不得记响应体: {bad}"


def test_shared_session_honors_env_proxy():
    """2026-11-23：共享会话必须接 trust_env —— 设 HTTP_PROXY/HTTPS_PROXY 即可让

    扫描流量原生过代理（ZAP/mitmdump 复核在线化）。三个 ClientSession 构造点
    （共享会话 / 临时会话 / 协议重试 fresh 会话）都要有，漏一个就是半截链路。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "core" / "utils.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    assert src.count("trust_env=True") >= 3, "共享会话 trust_env 接线缺失"


def test_session_referer_leak_switched_to_zap_history():
    """collectors 会话测试的 Referer 泄露检查必须走 ZAP 历史接口（Burp 已移除）。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "modules" / "collectors.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    assert "ZAP_API_URL" in src
    assert "Requires Burp history" not in src


def test_backup_file_leak_tuple_sig_no_crash():
    """2026-11-23 回归：BackupFileLeakEngine 归档探针 sig 是元组 ⇒ 不得再用

    sig.startswith（曾 AttributeError 使引擎静默死亡、丢失此前全部 finding）。
    修复必须是 isinstance(sig, tuple) 分支 + 逐魔数 startswith。"""
    import asyncio
    from vulnclaw.engines.logic_leak_engines_2 import BackupFileLeakEngine

    src_ok = "isinstance(sig, tuple)" in "".join(
        __import__("inspect").getsource(BackupFileLeakEngine.scan).splitlines())
    assert src_ok, "归档探针 sig 元组分支丢失（回归到 AttributeError 老路）"

    async def _run():
        eng = BackupFileLeakEngine()
        return await eng.scan("http://127.0.0.1:41079", None)

    out = asyncio.run(_run())
    assert isinstance(out, list), "scan 异常 ⇒ 引擎静默死亡回归"


# ---------------- 工具背书字段 → 报告消费端（2026-11-23 R-C2） ----------------


def _tool_endorsed_finding():
    from tests.lab import LAB_BASE  # P1-5：靶场基址单一事实源
    return {
        "type": "fastjson_jndi", "severity": "Critical",
        "url": LAB_BASE + "/fastjson-app", "parameter": "body",
        "confidence": "high",
        "judged_by": "tool:nuclei",
        "template_id": "http/cves/2022/CVE-2022-25845.yaml",
        "tool_severity": "critical",
        "tool_endorsement_scope": "jndi_uri_row",
        "evidence": "template matched",
    }






def test_engine_baseline_full_run_enumerates_artifact_only():
    """v4.4 守卫：全量口径必须把 ARTIFACT_ONLY 并进 wanted（枚举没接 = 报告永远少四行）。"""
    from pathlib import Path as _P
    src = (_P(__file__).resolve().parents[1] / "scripts" / "engine_baseline.py").read_text(encoding="utf-8")
    assert "set(ENGINE_TARGETS) | set(ARTIFACT_ONLY)" in src, "engine_baseline 全量枚举未并入 ARTIFACT_ONLY（假接线回归）"
    assert src.count("artifact_only") >= 3, "artifact_only 分支/渲染缺失"
    assert '("input_header_engines", "CRLFEngine"' in src, "crlf 未进 ENGINE_TARGETS（check 逐点直跑回退）"
    assert '("input_header_engines", "HPPEngine"' in src, "hpp 未进 ENGINE_TARGETS（check 逐点直跑回退）"
    _ll_src = (_P(__file__).resolve().parents[1] / "scripts" / "local_lab.py").read_text(encoding="utf-8")
    assert "__hostreflect__" in _ll_src, "host_header 靶点缺失（fixture/spec 回退）"
    assert '"host_header": "探测面' not in src, "host_header 仍在 CHECK_ONLY skip（R4 转ok回退）"
    eb_src = src
    assert "_build_synthetic_apk" in eb_src and eb_src.count("_build_synthetic_apk") >= 2, "合成 APK 构造器缺失或未接线（R5 回退）"
    assert '"mobile_static": "需要 APK/IPA' not in eb_src, "mobile_static 仍在 ARTIFACT_ONLY（R5 转ok回退）"
    assert "_build_synthetic_iac_dir" in eb_src and eb_src.count("_build_synthetic_iac_dir") >= 2, "合成 IaC 构造器缺失或未接线（R6 回退）"
    assert '"iac_misconfig": "trivy config' not in eb_src, "iac_misconfig 仍在 ARTIFACT_ONLY（R6 转ok回退）"
    assert "_build_synthetic_binary" in eb_src and eb_src.count("_build_synthetic_binary") >= 2, "合成 PE 构造器缺失或未接线（R7 回退）"
    assert '"re_static": "需要二进制样本' not in eb_src, "re_static 仍在 ARTIFACT_ONLY（R7 转ok回退）"
    assert "v3 check 逐点待实现" not in src, "crlf 仍在 CHECK_ONLY skip（R3 转ok回退）"

def test_judged_by_vocabulary_closed_set():
    """FINDING_SCHEMA §9 铁律：judged_by 字面量前缀闭集 = {tool:, builtin:}（漂移即红）。"""
    import re
    from pathlib import Path as _P
    root = _P(__file__).resolve().parents[1] / "src" / "vulnclaw"
    bad = []
    for py in sorted(root.rglob("*.py")):
        try:
            text = py.read_text(encoding="utf-8")
        except Exception:
            continue
        for i, ln in enumerate(text.splitlines(), 1):
            if "judged_by" not in ln:
                continue
            parts = ln.replace(chr(39), chr(34)).split(chr(34))
            for idx in range(1, len(parts), 2):
                lit = parts[idx]
                if not lit or len(lit) > 60:
                    continue
                m = re.match(r"^[a-z][a-z0-9_]{0,20}:", lit)
                if m and m.group(0)[:-1] not in ("tool", "builtin"):
                    bad.append(py.name + ":" + str(i) + ":" + repr(lit))
    assert not bad, "judged_by 出现闭集外前缀（词汇漂移）: " + repr(bad)


def test_finding_schema_doc_documents_endorsement_vocab():
    """FINDING_SCHEMA.md §9 必须与代码词汇同步：两个前缀 + 伴生字段都在文档。"""
    from pathlib import Path as _P
    doc = _P(__file__).resolve().parents[1] / "docs" / "FINDING_SCHEMA.md"
    text = doc.read_text(encoding="utf-8")
    assert "工具背书词汇表" in text, "FINDING_SCHEMA.md 缺 §9 背书词汇表（文档漂移）"
    for token in ("tool:<name>", "builtin:<engine>", "template_id", "tool_severity", "tool_endorsement_scope"):
        assert token in text, "FINDING_SCHEMA.md 缺词汇 " + token

def test_tool_endorsement_fields_survive_compact_report_full():
    """模式C 落库四字段必须在 summary/full JSON 明细里透传（2026-11-23 R-C2）。

    修复前 compact_report 的 safe_keys 白名单没有 judged_by/template_id/
    tool_severity/tool_endorsement_scope ⇒ 字段在报告层被整列裁掉，
    人工复核拿到的 JSON 无法按条回溯工具模板 —— 「生产端有、消费端无」。
    """
    from vulnclaw.core.report_generator import compact_report
    out = compact_report({"vulnerabilities": [_tool_endorsed_finding()]}, detail="full")
    v = out["vulnerabilities"][0]
    for key in ("judged_by", "template_id", "tool_severity", "tool_endorsement_scope"):
        assert key in v, f"full 档丢失工具背书字段 {key}"
    assert v["judged_by"] == "tool:nuclei"
    assert v["template_id"].endswith("CVE-2022-25845.yaml")


def test_tool_endorsement_fields_survive_compact_report_compact():
    """compact 档（最小集）至少保留 judged_by / template_id / tool_severity。"""
    from vulnclaw.core.report_generator import compact_report
    out = compact_report({"vulnerabilities": [_tool_endorsed_finding()]}, detail="compact")
    v = out["vulnerabilities"][0]
    for key in ("judged_by", "template_id", "tool_severity"):
        assert key in v, f"compact 档丢失工具背书字段 {key}"


def test_render_html_shows_tool_endorsement_badge():
    """带 judged_by=tool:nuclei 的 finding 在 HTML 明细卡上必须出现背书徽章与模板名。"""
    from vulnclaw.core.report_generator import render_html
    html = render_html({"vulnerabilities": [_tool_endorsed_finding()]}, detail="full")
    assert "背书" in html, "HTML 明细卡缺少工具背书徽章"
    assert "CVE-2022-25845" in html, "背书徽章未回溯到模板 ID"


def test_render_html_no_badge_without_tool_endorsement():
    """没有 judged_by 的 finding 不出徽章（不伪造空壳，口径同 judge_provenance 卡）。"""
    from vulnclaw.core.report_generator import render_html
    plain = {"type": "xss_reflected", "severity": "Medium", "url": "http://x/", "evidence": "e"}
    html = render_html({"vulnerabilities": [plain]}, detail="full")
    assert "背书" not in html


def test_csv_export_includes_tool_endorsement_columns():
    """CSV/PDF 共用的 _CSV_COLUMNS 必须包含工具背书四列（表格式复核消费端）。"""
    import csv as _csv
    import tempfile
    from pathlib import Path
    from vulnclaw.core.report_generator import export_csv
    data = {"vulnerabilities": [_tool_endorsed_finding()]}
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "out.csv"
        export_csv(data, str(p))
        with open(p, "r", encoding="utf-8-sig") as fh:
            header = next(_csv.reader(fh))
    for col in ("judged_by", "template_id", "tool_severity", "tool_endorsement_scope"):
        assert col in header, f"CSV 缺工具背书列 {col}"


# ---------------- 契约驱动 fuzzing（2026-11-23 R-C3：schema_fuzz 引擎） ----------------


def test_schema_fuzz_pure_functions_offline():
    """R-C3 纯函数离线单测：文档判定 + 500 分级（低误报铁律：4xx 绝不报）。"""
    from vulnclaw.engines.api_security_engines import (
        _looks_like_openapi_doc, _schema_fuzz_severity)
    doc = json.dumps({"openapi": "3.0.1", "paths": {"/a": {"post": {}}}})
    assert _looks_like_openapi_doc(200, doc)
    assert not _looks_like_openapi_doc(404, doc), "404 文档不得判真"
    assert not _looks_like_openapi_doc(200, "not json"), "非 JSON 不得判真"
    no_paths = json.dumps({"openapi": "3.0.1"})
    assert not _looks_like_openapi_doc(200, no_paths), "无 paths 不得判真（防误当契约）"
    assert _schema_fuzz_severity(500, "Traceback (most recent call last):\nTypeError: x") == "High"
    assert _schema_fuzz_severity(500, "") == "Medium", "裸 500 ⇒ Medium（保守）"
    assert _schema_fuzz_severity(400, "bad request") == "", "4xx=正确校验 ⇒ 绝不报"
    assert _schema_fuzz_severity(200, "ok") == "", "2xx ⇒ 绝不报"


def test_schema_fuzz_engine_registered_and_cased():
    """R-C3 注册与用例生成守卫：引擎进注册表、__all__、用例顺序=类型混淆在前。"""
    from vulnclaw.core.scanner import get_all_engines
    from vulnclaw.engines import api_security_engines as m
    names = [e.name for e in get_all_engines()]
    assert "schema_fuzz" in names, "schema_fuzz 未进引擎注册表（自动发现失效）"
    assert "SchemaFuzzEngine" in m.__all__
    schema = {"type": "object", "properties": {"page": {"type": "integer"},
                                              "name": {"type": "string"},
                                              "mode": {"type": "string", "enum": ["fast", "slow"]}},
              "required": ["page"]}
    cases = m.SchemaFuzzEngine._build_cases(schema)
    assert 1 <= len(cases) <= 3
    descs = " | ".join(str(c[1].get("desc")) for c in cases)
    assert "类型混淆" in descs, "类型混淆用例缺失"
    assert "必填缺失" in descs, "必填缺失用例缺失"
    assert "枚举外值" in descs, "枚举外值用例缺失"
    first_desc = str(cases[0][1].get("desc"))
    assert "类型混淆" in first_desc, "类型混淆用例不在最前（负向验证顺序纪律）"
    base = m.SchemaFuzzEngine._baseline_body(schema)
    assert base == {"page": 1}, "基线 body 必须按 required+类型 生成"


def test_schema_fuzz_e2e_on_lab():
    """R-C3 E2E（8090 存活时）：scan 直跑，必填缺失用例实锤 High 异常泄露。

    断言：正确校验用例不产出 finding；必填缺失实锤 High 带 traceback 证据；
    低噪纪律（该端点 ≤1 条 finding）。
    """
    from tests.lab import LAB_BASE, lab_url
    try:
        import urllib.request
        urllib.request.urlopen(lab_url("/__baseline__"), timeout=4)
    except Exception:
        pytest.skip("local_lab 8090 未运行，E2E 跳过（离线守卫已覆盖判定逻辑）")
    import asyncio
    from vulnclaw.engines.api_security_engines import SchemaFuzzEngine

    async def _run():
        return await SchemaFuzzEngine().scan(LAB_BASE, None)

    out = asyncio.run(_run())
    assert isinstance(out, list) and len(out) >= 1, "8090 靶场在，schema_fuzz 零检出 ⇒ 判定链断裂"
    f = out[0]
    assert "SchemaFuzz" in str(f.get("type")), "type 命名不含 SchemaFuzz: " + str(f.get("type"))
    assert f.get("severity") == "High", "必填缺失+堆栈应 High，实得 " + str(f.get("severity"))
    assert "traceback" in str(f.get("evidence", "")).lower(), "evidence 必须带堆栈片段"
    assert "/api/schema-fuzz-target" in str(f.get("url"))

