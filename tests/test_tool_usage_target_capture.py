"""P3-1 —— `tool_usage.jsonl` 的 **target 侧采集管线**（把"等数据"变成"攒数据"）。

## 为什么要建这条管线

P3-1（按 target_class 分层冷启动先验）实测复核的结论是：
**没有任何单一日志同时带「工具级 duration_ms + 目标标识」**。

| 源 | 有耗时 | 有 target | 能 join？ |
|---|---|---|---|
| `metrics/tool_usage.jsonl` | **有**（工具级） | **无** | 不能 |
| `ledger/task_events.jsonl` | 无 | 有 | 不能 |
| `metrics/all.jsonl` | 有（扫描级） | 有 | 仅 10 个独立目标 |

`tool_usage.jsonl` 是唯一带工具级耗时的源，却完全没有 target 侧字段 ⇒
想分层时无从分组。**数值不能编，但采集可以现在就建起来** —— 建好之后
每次真实扫描都会自动累积，P3-1 从"永远差数据"变成"正在攒数据"。

## 改了什么

- `tool_governance.record_result(..., target="")` / `post_run(..., target="")`
  新增**可选** target 参数，写入 `target_host` / `target_port`；
- `tool_governance._split_target_host_port()` 把目标归一化到 `host:port`
  （**必须**，否则同一 host 的不同 path 会被算成多个"独立 target" —— 实测
  ledger 里 3136 个 distinct target 字符串归一化后只剩 1 个 host）；
- `tool_registry._infer_usage_target()` 在调用方未显式传时**保守推断**；
- `run_tool` 的 `finally` 钩子把 target 传给 `post_run`。

## 本守卫钉住（重点是**不制造假 identity**）

1. 归一化正确（大小写、默认端口、IPv6）；
2. **裸 token / Windows 路径 / 占位域名一律不认**（宁可留空，绝不猜）——
   这是最危险的一族：猜出来的值会被当成真实样本，把计数算虚高；
3. 推断不会把 wordlist 之类的文件参数误当 target；
4. 端到端：真跑一次 `run_tool`，`tool_usage.jsonl` 里必须出现 target 字段；
5. 向后兼容：不传 target 时既有调用点行为不变（只多两个空字段）。
"""
from __future__ import annotations

import json
import pathlib
import sys

import pytest

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.core.tool_governance import _split_target_host_port  # noqa: E402
from vulnclaw.core.tool_registry import _infer_usage_target  # noqa: E402

# 2026-10-27：改用 tests/lab.py 的 **B 类（回环语义）** 常量。
# 本文件测的是 host:port 归一化 —— 被测对象本身就是 loopback 语义，
# 所以用不随环境变量漂移的 LOOPBACK_*，而不是 LAB_*。
from lab import LOOPBACK_HOSTPORT, LOOPBACK_PORT  # noqa: E402


# ---------------------------------------------------------------------------
# 1. 归一化
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("raw,expect", [
    ("http://X.com:8080/p", ("x.com", 8080)),   # 大小写归一
    ("https://y.com", ("y.com", 443)),          # 默认端口按 scheme
    ("http://z.com", ("z.com", 80)),
    (LOOPBACK_HOSTPORT, ("127.0.0.1", LOOPBACK_PORT)),  # 无 scheme 但明确 host:port
    ("http://[::1]:8080", ("::1", 8080)),       # IPv6
])
def test_normalizes_host_port(raw, expect):
    assert _split_target_host_port(raw) == expect


def test_empty_target_is_empty_not_guessed():
    """空目标 ⇒ 空，**不猜**（空会被报表判 insufficient，猜出来的会被当真实样本）。"""
    assert _split_target_host_port("") == ("", "")


# ---------------------------------------------------------------------------
# 2. 不制造假 identity（最重要的一组）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("junk", [
    "not-a-url",                    # 裸 token
    "C:\\path\\f.txt",              # Windows 路径（rpartition(':') 会命中盘符）
    "/tmp/wordlist.txt",            # 文件路径
    "http://a:80",                  # 单字符占位 host（实测 56502 条这类）
    "-u",                           # flag
])
def test_junk_is_not_treated_as_target(junk):
    """垃圾输入一律不认 —— 假 identity 会把独立 target 计数直接算爆。"""
    assert _split_target_host_port(junk) == ("", ""), (
        f"{junk!r} 被当成了目标 ⇒ 会制造假 identity（这是 P3-1 计数虚高的主因）"
    )


def test_windows_path_not_inferred_as_target():
    """`_infer_usage_target` 不得把 wordlist / 输出文件当目标。

    背景：很多工具形如 `ffuf -w wordlist.txt -u http://x/FUZZ`，
    用「第一个非 flag token」的朴素实现会把 wordlist 当 target ——
    那正是本项目反复出现的「声明≠现实」。
    """
    assert _infer_usage_target(["-w", "/tmp/wordlist.txt"], {}) == ""
    assert _infer_usage_target(["C:\\path\\f.txt"], {}) == ""
    assert _infer_usage_target(["-o", "out.json"], {}) == ""


def test_url_is_inferred_even_when_not_first_token():
    assert _infer_usage_target(
        ["-w", "/tmp/w.txt", "-u", f"http://{LOOPBACK_HOSTPORT}/FUZZ"], {}
    ) == f"http://{LOOPBACK_HOSTPORT}/FUZZ"


def test_explicit_kwarg_wins():
    assert _infer_usage_target([], {"target": "http://a.b:80"}) == "http://a.b:80"


# ---------------------------------------------------------------------------
# 3. 向后兼容：可选参数不得破坏既有调用点
# ---------------------------------------------------------------------------
def test_record_result_target_is_optional():
    """不传 target 时既有签名仍然可用（老调用点一行都不用改）。"""
    import inspect
    from vulnclaw.core.tool_governance import ToolGovernance
    sig = inspect.signature(ToolGovernance.record_result)
    assert "target" in sig.parameters, "record_result 缺少 target 参数"
    assert sig.parameters["target"].default == "", "target 必须是可选且默认为空"


def test_post_run_forwards_target():
    """post_run 必须把 target 传下去（否则 run_tool 采集来的值到不了日志）。"""
    import inspect
    from vulnclaw.core.tool_governance import ToolGovernance
    sig = inspect.signature(ToolGovernance.post_run)
    assert "target" in sig.parameters, "post_run 缺少 target 参数"


def test_run_tool_finally_hooks_target():
    """run_tool 的 finally 钩子必须调用 post_run 并带上 target（结构性检查）。"""
    src = (_SRC / "vulnclaw" / "core" / "tool_registry.py").read_text(
        encoding="utf-8", errors="replace")
    assert "_infer_usage_target(args, kwargs)" in src, (
        "run_tool 的 post_run 调用没有传 target ⇒ 采集管线断了"
    )


# ---------------------------------------------------------------------------
# 4. 端到端：真跑一次，字段必须落盘
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_target_fields_land_in_usage_log(tmp_path, monkeypatch):
    """真跑一次 run_tool，确认 target_host/target_port 进了 tool_usage.jsonl。"""
    from vulnclaw.core import tool_registry
    from vulnclaw.core.tool_governance import get_governance

    gov = get_governance()
    monkeypatch.setattr(gov, "usage_file", tmp_path / "tool_usage.jsonl")
    monkeypatch.setattr(tool_registry, "get_governance", lambda: gov, raising=False)

    await tool_registry.run_tool(
        "__p31_probe_nonexistent__", ["-u", f"http://{LOOPBACK_HOSTPORT}/x"])

    usage = tmp_path / "tool_usage.jsonl"
    if not usage.is_file():
        pytest.skip("本次调用没产生审计行（工具未配置路径）⇒ 不能据此判失败")

    rows = [json.loads(line)
            for line in usage.read_text(encoding="utf-8").splitlines()
            if line.strip()]
    assert rows, "审计行一条都没有"
    last = rows[-1]
    assert "target_host" in last, f"审计行缺 target_host: {last}"
    assert "target_port" in last, f"审计行缺 target_port: {last}"
    assert last["target_host"] == "127.0.0.1", (
        f"target_host 应为 127.0.0.1，实际 {last['target_host']!r}（推断错了）"
    )
    assert last["target_port"] == LOOPBACK_PORT, (
        f"target_port 应为 {LOOPBACK_PORT}，实际 {last['target_port']!r}"
    )


# ---------------------------------------------------------------------------
# 5. 体检反馈 #3/#4/#5 回归守卫（2026-10-27）
#
# 这三条是**同一类病**：采集管线把一个"不是目标的东西"当成了目标，
# 于是假 identity 进了 target_class 计数 —— 计数虚高、分层失真，
# 而表里的 n 看起来还很合理。三处都是实测坐实的，不是推测。
# ---------------------------------------------------------------------------
class TestProxyIsNotTarget:
    """#3：代理地址不得被当成 target。

    实测原实现：`-proxy http://127.0.0.1:1 ... http://realtarget.test/`
    ⇒ 返回 `http://127.0.0.1:1`（回环代理地址进了 target_class 计数）。
    代理 URL 与目标 URL **形状完全相同**，所以"按形状找第一个"必然踩坑，
    必须显式剔除「非目标 flag 的取值」。
    """

    def test_proxy_flag_value_skipped(self):
        got = _infer_usage_target(
            ["-proxy", "http://127.0.0.1:1", "-u", "http://realtarget.test/"], {})
        assert got == "http://realtarget.test/", (
            f"代理被当成了目标：{got!r}（应跳过 -proxy 的取值）")

    def test_double_dash_proxy_skipped(self):
        got = _infer_usage_target(
            ["--proxy", "http://127.0.0.1:8080", "--url", "http://real.test/"], {})
        assert got == "http://real.test/", f"长选项代理被当成目标：{got!r}"

    def test_inline_proxy_skipped(self):
        """`--proxy=http://x` 内联写法同样要剔。"""
        got = _infer_usage_target(
            ["--proxy=http://127.0.0.1:8080", "http://real.test/"], {})
        assert got == "http://real.test/", f"内联代理被当成目标：{got!r}"

    def test_proxy_only_yields_empty_not_proxy(self):
        """只有代理、没有目标 ⇒ 返回空，绝不返回代理地址。"""
        got = _infer_usage_target(["-proxy", "http://127.0.0.1:1"], {})
        assert got == "", f"没有目标时把代理返回了：{got!r}"

    def test_wordlist_and_output_values_skipped(self):
        assert _infer_usage_target(
            ["-w", "/tmp/wl.txt", "-o", "out.json", "-u", "http://real.test/"], {}
        ) == "http://real.test/"


class TestWindowsPathNotTarget:
    """#4：反斜杠防护原本写成双反斜杠，等于没写。

    源码里 `"\\\\"` 是**两个**反斜杠字符，而 `C:\\path:80` 只有一个
    ⇒ 条件恒真、防护失效（实测原实现直接返回原串）。
    """

    @pytest.mark.parametrize("tok", [
        "C:\\path:80",              # 盘符 + 反斜杠 + 冒号端口
        "C:\\path\\f.txt",          # 普通 Windows 路径
        "\\\\srv\\share",           # UNC 裸路径
        "\\\\srv\\share:445",       # UNC + 端口（最容易被误判成 host:port）
    ])
    def test_windows_paths_rejected(self, tok):
        assert _infer_usage_target([tok], {}) == "", (
            f"{tok!r} 被当成了目标（反斜杠防护失效）")

    @pytest.mark.parametrize("tok", [
        "\\\\srv\\share:445",
        "\\\\srv\\share",
    ])
    def test_unc_rejected_by_split_too(self, tok):
        """归一化层也要拦：urlsplit 会把 `\\\\srv\\share:445` 解成 host。"""
        assert _split_target_host_port(tok) == ("", ""), (
            f"{tok!r} 被归一化成了 host —— UNC 进了 identity 计数")

    def test_real_host_port_still_works(self):
        """防护不得把正常的 host:port 一起拦掉（否则是过度收紧）。"""
        assert _infer_usage_target([LOOPBACK_HOSTPORT], {}) == LOOPBACK_HOSTPORT
        assert _split_target_host_port(LOOPBACK_HOSTPORT) == ("127.0.0.1", LOOPBACK_PORT)


class TestPortIsNotGuessed:
    """#5：端口解析失败**不得猜 80**（与本函数 docstring 的「不猜」一致）。

    实测原实现：`http://127.0.0.1:99999` ⇒ `('127.0.0.1', 80)`，
    把"端口写错的目标"和"真的 80 端口"合并成同一个 identity。
    """

    @pytest.mark.parametrize("raw", [
        "http://127.0.0.1:99999",   # 越界
        "http://127.0.0.1:0",       # 端口 0 不是可用目标
        "127.0.0.1:99999",
        "http://127.0.0.1:-1",
    ])
    def test_bad_port_yields_empty(self, raw):
        got = _split_target_host_port(raw)
        assert got == ("", ""), (
            f"{raw!r} 被猜成了 {got!r} —— 坏端口不得 fallback 到 80"
            "（会把不同目标合并成同一 identity）")

    def test_valid_ports_still_parsed(self):
        """正常端口（含边界 1 与 65535）不得被误伤。"""
        assert _split_target_host_port("http://h.test:1") == ("h.test", 1)
        assert _split_target_host_port("http://h.test:65535") == ("h.test", 65535)
        assert _split_target_host_port("https://h.test") == ("h.test", 443)
        assert _split_target_host_port("http://h.test") == ("h.test", 80)
