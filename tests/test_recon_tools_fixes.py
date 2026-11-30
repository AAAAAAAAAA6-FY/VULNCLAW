# -*- coding: utf-8 -*-
"""批量摸底修复的单元测试（ffuf stdout 回退 / katana 解析 / ToolGov 降级消噪 / OOB 缺失短路 / nuclei 超时配置）。"""
import asyncio

import pytest

from vulnclaw.modules.vuln_scanner.directory_ffuf import _parse_ffuf_stdout_rows
from vulnclaw.core.tool_governance import ToolGovernance
from vulnclaw.core import oob_channel
from vulnclaw.config.settings import settings


# ---------------- 0. 孤儿工具进程治理（2026-09-19） ----------------
# 注：本机 IDE 注入的 safe-delete 钩子会拦截**真实的进程 kill**（OSError(50)），
# 所以这里一律用假进程对象验证行为，不真起子进程、不真杀——判据等价且可稳定复现。


def test_sandbox_local_kills_process_tree_on_timeout(monkeypatch):
    """超时路径必须调用进程树清理。

    为什么：`_sandbox_local` 原实现超时只 `wait_for` 取消等待、从不 kill
    ⇒ katana/nuclei/ffuf 在后台继续跑成孤儿（实测 20 个残留，任务管理器可见）。
    """
    from vulnclaw.core import tool_registry as _tr

    class _FakeProc:
        pid = 4242
        returncode = -1

        def kill(self):  # pragma: no cover - 由 _kill_process_tree 内部调用
            pass

        async def communicate(self, *a, **k):
            # 直接抛 TimeoutError（而非等 wait_for 取消）→ 协程被正式 await，无未等待警告
            raise asyncio.TimeoutError

        async def wait(self):
            return -1

    class _FakeAsyncio:
        """只替换 tool_registry 模块内的 asyncio 引用，不动全局模块。"""

        TimeoutError = asyncio.TimeoutError
        CancelledError = asyncio.CancelledError
        subprocess = asyncio.subprocess

        @staticmethod
        async def create_subprocess_exec(*a, **k):
            return _FakeProc()

        @staticmethod
        async def wait_for(coro, timeout):
            raise asyncio.TimeoutError

    killed = []

    async def _fake_kill_tree(proc, tool_name=""):
        killed.append(getattr(proc, "pid", None))

    monkeypatch.setattr(_tr, "asyncio", _FakeAsyncio)
    monkeypatch.setattr(_tr, "_kill_process_tree", _fake_kill_tree)

    import pytest

    with pytest.raises(asyncio.TimeoutError):
        asyncio.new_event_loop().run_until_complete(
            _tr._sandbox_local(["dummy-tool"], 1, None)
        )
    assert killed == [4242], "超时必须先清理进程树再抛错，否则工具会变成孤儿进程"


def test_reap_orphan_tools_kills_only_dead_parent_subprocesses(monkeypatch, tmp_path):
    """启动清理的安全边界：只杀**已声明工具**中"父进程已消失"的残留进程。

    判据（2026-09-19 二次修正）：按"已声明工具名"匹配，而非"exe 在 thirdparty/ 下"——
    后者会漏掉装在别处的工具（实测 katana 实际位于 `C:\\Users\\<u>\\go\\bin\\katana.exe`，
    首版清理返回 0 个）。

    - 父进程仍存活（= 正常扫描在跑的工具）→ 跳过；
    - 非工具进程（系统/用户程序）→ 绝不碰。
    """
    import os as _os

    import psutil as _ps

    from vulnclaw.core import tool_registry as _tr

    class _FakeProc:
        def __init__(self, name, ppid):
            self.info = {"pid": 1, "name": name, "ppid": ppid}
            self.killed = False

        def kill(self):
            self.killed = True

    orphan = _FakeProc("katana.exe", 999999)              # 已声明工具 + 父进程已死 → 杀
    live_parent = _FakeProc("nuclei.exe", _os.getpid())   # 已声明工具 + 父进程存活 → 跳过
    nontool = _FakeProc("notepad.exe", 999999)            # 非工具进程 → 绝不碰

    monkeypatch.setattr(
        _ps, "process_iter", lambda attrs=None: iter([orphan, live_parent, nontool])
    )
    monkeypatch.setattr(_ps, "pid_exists", lambda pid: pid == _os.getpid())

    assert _tr.reap_orphan_tools() >= 1
    assert orphan.killed is True
    assert live_parent.killed is False, "父进程存活时不得清理（会误杀活跃扫描的工具）"
    assert nontool.killed is False, "非本项目工具进程绝不碰"


def test_install_kill_on_exit_job_is_safe_and_idempotent():
    """Job Object 安装必须幂等且绝不抛异常（失败静默降级）。

    真实效果（父进程被**硬杀**后子进程被自动带走 = "手动关闭也关得干净"）已由
    临时验收脚本实测 PASS；本用例守"安全不炸 + 可重复调用"这条底线。
    """
    from vulnclaw.core.tool_registry import install_kill_on_exit_job

    first = install_kill_on_exit_job()
    assert isinstance(first, bool)
    second = install_kill_on_exit_job()
    assert isinstance(second, bool)
    assert second is True or first is False  # 幂等：第二次沿用首次结果


# ---------------- 1. ffuf stdout 表格回退解析 ----------------
def test_ffuf_stdout_rows_parses_table():
    sample = """
:: Progress: [4/4] :: Job [1/1] :: 0 req/sec :: Errors: 0 ::
admin                    [Status: 200, Size: 276794, Words: 6093, Lines: 543, Duration: 685ms]
https://www.audible.com/robots.txt  [Status: 200, Size: 21771, Words: 609, Lines: 543, Duration: 729ms]
/api/v2/catalog          [Status: 302, Size: 0, Words: 1, Lines: 1, Duration: 211ms]
notfound                 [Status: 404, Size: 19, Words: 2, Lines: 1, Duration: 10ms]
"""
    rows = _parse_ffuf_stdout_rows(sample)
    assert ("admin", 200) in rows
    assert ("https://www.audible.com/robots.txt", 200) in rows
    assert ("/api/v2/catalog", 302) in rows
    assert ("notfound", 404) in rows
    assert len(rows) == 4


def test_ffuf_stdout_rows_empty():
    assert _parse_ffuf_stdout_rows("") == []
    assert _parse_ffuf_stdout_rows(None) == []
    assert _parse_ffuf_stdout_rows("no table here") == []


# ---------------- 2. ToolGov 降级期失败不刷屏 ----------------
def test_toolgov_degraded_warns_once_then_silent(tmp_path, monkeypatch):
    gov = ToolGovernance()
    monkeypatch.setattr(gov, "health_file", tmp_path / "health.json")
    monkeypatch.setattr(gov, "usage_file", tmp_path / "tool_usage.jsonl")
    warned = []
    monkeypatch.setattr(oob_channel.logger, "warning", lambda msg, *a, **k: warned.append(msg))
    for _ in range(10):
        gov.record_result("katana", success=False, error="boom")
    assert len(warned) == 1
    assert not gov.is_healthy("katana")


def test_toolgov_success_recovers(tmp_path, monkeypatch):
    gov = ToolGovernance()
    monkeypatch.setattr(gov, "health_file", tmp_path / "health.json")
    monkeypatch.setattr(gov, "usage_file", tmp_path / "tool_usage.jsonl")
    for _ in range(3):
        gov.record_result("x", success=False)
    assert not gov.is_healthy("x")
    gov.record_result("x", success=True)
    assert gov.is_healthy("x")
    assert gov.health_snapshot("x")["consecutive_failures"] == 0


# ---------------- 3. OOB：interactsh-client 缺失时真实方法立即短路 ----------------
def test_oob_skips_itsh_when_binary_missing(monkeypatch):
    from vulnclaw.core.oob_channel import OOBChannel
    got = {}

    def fake_resolve(name):
        got["asked"] = name
        return None  # 二进制缺失

    async def never_run(*a, **k):
        got["run_tool_called"] = True
        raise AssertionError("二进制缺失时绝不应调用 run_tool（否则会走 8s 注册）")

    async def fake_dnslog(self):
        return None

    async def fake_webhook(self):
        return None

    # 2026-09-30 修：auto 链自 2026-09-21 起是
    #   interactsh → **webhook.site** → dnslog → selfhost（见 oob_channel 模块 docstring）。
    # 当时只桩了 dnslog ⇒ 未桩的 webhook 通道会**真实打 webhook.site API** 并返回 URL，
    # 于是 `assert out is None` 恒红（实测 `assert 'webhook.site/6647…' is None`），
    # 且本用例变成**依赖外网**的不确定用例。这里把 webhook/selfhost 一并桩掉：
    # 本用例要验的是"**itsh 二进制缺失 ⇒ 立即短路、绝不调 run_tool**"（否则走 8s 注册），
    # 不是"整条链是否可达" —— 后者属于通道自身的连通性测试。
    monkeypatch.setattr(OOBChannel, "_request_webhook_domain", fake_webhook)
    monkeypatch.setattr(oob_channel, "_selfhost_loop_active", lambda: False)
    monkeypatch.setattr(oob_channel, "is_channel_down", lambda: False)
    # 复位 interactsh 短期熔断，避免前序用例真实注册失败后短路本用例
    monkeypatch.setattr(oob_channel, "_ITSH_DOWN_UNTIL", 0.0)
    monkeypatch.setattr(oob_channel, "_ITSH_FAIL_STREAK", 0)
    monkeypatch.setattr(oob_channel, "resolve_tool_path", fake_resolve)
    monkeypatch.setattr(oob_channel, "run_tool", never_run)
    monkeypatch.setattr(OOBChannel, "_request_dnslog_domain", fake_dnslog)
    # 全通道失败会真实触发 mark_channel_down（300s 熔断），污染字母序后续 z24 测试 → 一并屏蔽
    monkeypatch.setattr(oob_channel, "mark_channel_down", lambda *a, **k: None)

    ch = OOBChannel(provider="auto")
    out = asyncio.run(ch.request_domain())
    assert out is None
    assert got["asked"] == "interactsh-client"
    assert not got.get("run_tool_called")
    assert not got.get("itsh_called")

# ---------------- 4. nuclei 超时配置 ----------------
def test_settings_nuclei_run_timeout_default():
    """断言**字段声明默认值**（240），而不是当前生效值。

    2026-09-19 修：原写法 `settings.nuclei_run_timeout == 240` 断言的是"当前生效值"，
    于是生产用 `.env` 把它提到 600（nuclei 实测需要更长窗口）后，本用例必然红——
    那是环境差异，不是回归。改为查 pydantic 字段默认值 + 生效值必须为正整数。
    """
    from vulnclaw.config.settings import Settings

    declared = Settings.model_fields["nuclei_run_timeout"].default
    assert declared == 240
    assert isinstance(settings.nuclei_run_timeout, int) and settings.nuclei_run_timeout > 0


# ---------------- 5. 爬虫：跨爬虫去重 + 深度/广度完整性（2026-09-19） ----------------
# 背景：一条 recon 里并存多套爬虫（同源 BFS / 迭代探索器 / 兜底 HTTP / 外部 katana）。
#   · 重复做无用功：各自维护 visited ⇒ 同一页面被不同爬虫重复请求（对目标的额外流量）；
#   · 覆盖不完整：① 同源爬虫对「带 query 的链接」只记参数、不深入 ⇒ 只能经带参链接
#     到达的页面永远爬不到；② 迭代探索器把 batch 之外的队尾、以及下一轮队列超出
#     max_crawl_batch 的部分**静默丢弃**。下面 4 个用例分别钉住这些判据（全部零真实网络）。


def test_crawl_key_normalizes_scheme_host_path():
    """去重键：scheme/host 大小写、fragment、尾斜杠折叠；**query 必须保留**（不同页面）。"""
    from vulnclaw.modules.recon import crawl_key

    assert crawl_key("HTTPS://T.Example/Path/") == crawl_key("https://t.example/Path")
    assert crawl_key("https://t.example/a#frag") == "https://t.example/a"
    assert crawl_key("https://t.example") == "https://t.example/"
    # query 不同 ⇒ 不同页面，绝不能折叠成同一个键
    assert crawl_key("https://t.example/a?x=1") != crawl_key("https://t.example/a")
    # 非 URL 串原样返回（不抛）
    assert crawl_key("/relative/path") == "/relative/path"


@pytest.mark.asyncio
async def test_same_origin_crawler_follows_query_links(monkeypatch):
    """带 query 的同源链接必须**入队深入**（原实现只记参数就 continue，覆盖不完整）。"""
    from vulnclaw.core import utils as _u
    from vulnclaw.modules import recon as _recon

    fetched = []

    async def _fake_get(url, **kw):
        fetched.append(url)
        if url.rstrip("/") == "https://t.example":
            return 200, '<a href="/a">A</a><a href="/b?q=1">B</a>', {}
        return 200, "ok", {}

    monkeypatch.setattr(_u, "async_get", _fake_get)
    reg: set = set()
    out = await _recon.crawl_same_origin(
        "https://t.example/", session=None, max_depth=2, max_urls=80, render=False,
        crawled_by_us=reg,
    )
    assert "https://t.example/b?q=1" in fetched, "带 query 的链接没有被深入抓取（覆盖不完整）"
    assert out.get("https://t.example/b?q=1") == ["q"], "带参链接的参数没有被记录"
    # 真实抓取过的 URL 必须登记进跨爬虫去重簿（否则后面还会被重复请求）
    assert _recon.crawl_key("https://t.example/a") in reg
    assert _recon.crawl_key("https://t.example/b?q=1") in reg


@pytest.mark.asyncio
async def test_iterative_explorer_skips_urls_already_crawled_by_us(monkeypatch):
    """迭代探索器**不得重复抓取**本仓已抓过的页面（消除多爬虫无用功）。"""
    from types import SimpleNamespace

    from vulnclaw.ai.orchestration.phases import phases_recon as pr
    from vulnclaw.modules.recon import crawl_key as _ck

    calls = []

    async def _fake_get(url, **kw):
        calls.append(url)
        return 200, "<html>no links</html>", {}

    monkeypatch.setattr(pr, "async_get", _fake_get)
    monkeypatch.setattr(pr, "get_safe_concurrency", lambda: 8)
    reg = {_ck("https://t.example/already")}
    orch = SimpleNamespace(
        target="https://t.example/", session=None,
        _extract_strings_from_json=lambda d: [], _is_likely_id=lambda s: False,
    )
    out = await pr._iterative_api_explorer(
        orch, ["https://t.example/already", "https://t.example/fresh"],
        max_rounds=1, crawled_by_us=reg,
    )
    assert calls == ["https://t.example/fresh"], f"重复抓取了已抓过的页面: {calls}"
    assert "https://t.example/fresh" in out
    assert _ck("https://t.example/fresh") in reg, "新抓取的页面未登记（下一轮还会重复）"


@pytest.mark.asyncio
async def test_iterative_explorer_keeps_discovered_beyond_batch(monkeypatch):
    """fast 档（batch=2）下已发现的 URL **不得**被静默丢弃。

    两处原实现丢弃点：① `batch` 之外的队尾（queue 被 next_queue 整个覆盖）；
    ② 下一轮队列超出 max_crawl_batch 的部分。这里 batch=2、共 5 个链接、4 轮，
    原实现只能抓到 2 个，修复后 5 个全部抓到。
    """
    from types import SimpleNamespace

    from vulnclaw.ai.orchestration.phases import phases_recon as pr

    links = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(1, 6))
    calls = []

    async def _fake_get(url, **kw):
        calls.append(url)
        body = links if url.rstrip("/") == "https://t.example" else "<html>leaf</html>"
        return 200, body, {}

    monkeypatch.setattr(pr, "async_get", _fake_get)
    monkeypatch.setattr(pr, "get_safe_concurrency", lambda: 8)
    monkeypatch.setattr(settings, "max_crawl_batch", 2, raising=False)
    monkeypatch.setattr(settings, "max_iterative_urls", 0, raising=False)

    orch = SimpleNamespace(
        target="https://t.example/", session=None,
        _extract_strings_from_json=lambda d: [], _is_likely_id=lambda s: False,
    )
    await pr._iterative_api_explorer(
        orch, ["https://t.example/"], max_rounds=4, crawled_by_us=set(),
    )
    got = {u for u in calls if u.rstrip("/") != "https://t.example"}
    assert got == {f"https://t.example/p{i}" for i in range(1, 6)}, (
        f"已发现的 URL 被丢弃（原实现把队尾/下一轮队列 cap 掉）: 只抓到 {sorted(got)}")


# ---------------- 侦察阶段「并发组2 饿死」守卫（2026-10-18，P0） ----------------
# 实测事故：靶场首页 17 个链接**一次都没进过端点池**，standard 档 RECALL 仅 1/72=1.4%、High 0/28；
# 日志里 [并发组1] 完成 与 [并发组2] 启动 各出现 0 次，只有 [深度侦察] 超时 (60s) ... 未完成 ['alive']。
# 机制：phases_recon.py 的 alive 是**串行 await**（不在并发组1 的 gather 保护内），
# 其 TimeoutError 穿透 run_group1() 冒泡出去 => 之后整段并发组2（含爬虫 recon_iterative）不可达。
# 本守卫机械化锁死两条不变量，防止将来任何改动把它打回去：
#   1) alive 单步的超时/异常必须被就地 containment，不得冒泡打断整段侦察；
#   2) await run_group1() 必须在 try 里，组1 失败不得饿死组2（组2 是端点池主要来源）。
# 用 AST 而非文本匹配：避免注释里出现同名字符串造成假绿/假红。

import ast as _ast
import pathlib as _pl

from vulnclaw.ai.orchestration.phases import phases_recon as _pr_mod

_PR_SRC = _pl.Path(_pr_mod.__file__)


def _pr_tree():
    return _ast.parse(_PR_SRC.read_text(encoding="utf-8"))


def _awaits_inside_try(tree, dotted_name):
    """返回 [(stmt, caught_names), ...]：所有位于 try 体内、且调用了 dotted_name 的语句。

    caught_names 是该 try 的全部 handler 能捕获的异常名（含 asyncio.TimeoutError / Exception）。
    """
    hits = []
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Try):
            continue
        caught = set()
        for h in node.handlers:
            caught.add("*" if h.type is None else _ast.unparse(h.type))
        for stmt in node.body:
            for sub in _ast.walk(stmt):
                if isinstance(sub, _ast.Call) and _ast.unparse(sub.func) == dotted_name:
                    hits.append((stmt, frozenset(caught)))
                    break
    return hits


def _all_awaits(tree, dotted_name):
    """全部 await <dotted_name>(...) 语句节点（无论是否被 try 包裹）。"""
    out = []
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Await):
            continue
        v = node.value
        if isinstance(v, _ast.Call) and _ast.unparse(v.func) == dotted_name:
            out.append(node)
    return out


def test_recon_alive_single_step_timeout_is_contained():
    """alive 单步必须就地 containment：捕获 asyncio.TimeoutError（且兜住一般异常）。

    为什么：它是串行 await，单步超时冒泡会让整段并发组2（含爬虫）不可达，
    实测导致 17 个端点全丢、RECALL 1.4%。缺口要如实记 WARNING，但不得冒泡。
    """
    tree = _pr_tree()
    hits = _awaits_inside_try(tree, "self._track_deep_step")
    assert hits, "未找到 try 包裹的 _track_deep_step 调用（alive 保护丢失？）"
    timeout_ok = [c for _s, c in hits if "asyncio.TimeoutError" in c]
    assert timeout_ok, ("alive/_track_deep_step 未被 try/except asyncio.TimeoutError 包裹：" +
                       # 2026-10-26 P0（体检报告复核）：原写 `ast.dump`，而本模块只
                       # `import ast as _ast` ⇒ 该行在 assert 消息体里，只在断言**失败
                       # 时**才求值 ⇒ 守卫抓到回归的瞬间 NameError 顶替 AssertionError，
                       # 真实失败原因全丢（体检报告已实测证实）。改用 _ast。
                       str([(_ast.dump(_s)[:40], sorted(c)) for _s, c in hits]) +
                       "。单步超时会冒泡打断并发组2（端点池饥饿）。")
    # 捕获 TimeoutError 的**那个** try 自身还必须兜住一般异常。
    # 只判「是否存在某个捕获 Exception 的 try」会被别的 try 蒙混过关：把这个 try 的
    # except 收窄成特定异常，单点失败照样冒泡、并发组2 照样饿死，而守卫仍然绿。
    timeout_caught = [c for c in timeout_ok if "Exception" in c or "*" in c]
    assert timeout_caught, (
        "捕获 asyncio.TimeoutError 的 try 未兜住一般异常（收窄该 except 即让单步失败"
        "冒泡、并发组2 重新不可达）：" + str([sorted(c) for c in timeout_ok]))


def test_recon_group1_failure_does_not_starve_group2():
    """await run_group1() 必须被 try 包裹：组1 失败不得跳过并发组2。

    为什么：并发组2 含 recon_static_endpoints 与爬虫 recon_iterative，是端点池主要来源；
    组1 内任一异常冒泡即可让整段不可达，且日志不留「组1 完成 / 组2 启动」痕迹，只能靠人工比对发现。
    """
    tree = _pr_tree()
    total = _all_awaits(tree, "run_group1")
    assert total, "未找到 await run_group1()（侦察结构被改动？本守卫需同步更新）"
    guarded = _awaits_inside_try(tree, "run_group1")
    assert guarded, ("await run_group1() 没有任何 try/except 保护：组1 失败将饿死并发组2，" +
                    "爬虫与静态端点收割整段不可达（实测端点池零产出）。")
    assert len(guarded) == len(total), (
        "存在未保护的 await run_group1()：共 %d 处，仅 %d 处被 try 包裹。" % (len(total), len(guarded)))
    # 有 try 还不够：这个 try 必须真的兜住失败。except 若被收窄成特定异常，
    # 组1 的异常照样冒泡、组2 照样饿死 —— 那正是本次 P0 的原始形态。
    wide_enough = [c for _s, c in guarded if "Exception" in c or "*" in c]
    assert wide_enough, (
        "run_group1() 的 try 未捕获一般异常（收窄 except 即恢复饿死缺陷）："
        + str([sorted(c) for _s, c in guarded]))
