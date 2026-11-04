"""守卫：测试代码里不得出现无上限的等待。

## 为什么需要这个文件

2026-11-03 一轮权威全量（v18）跑到 39.2% 时永久挂住 —— 不是慢，是没有任何输出
也不再推进（判据是 pytest tmpdir 的目录 mtime 不再变化，不是日志尾巴；`-q` 只在
跨 72 字符边界时刷 `[ NN%]`）。真凶是 `tests/test_generated_reports_guard.py`
在 pytest 进程内同步调用生成器，没有超时也没有子进程隔离。

事后静态扫描整个 `tests/` 又发现两类同型风险：

1. **`aiohttp.ClientSession()` 不写 `timeout=`** —— 吃 aiohttp 默认 `total=300s`。
   测试都指向本地 fixture 服务器，一旦那台没起来或引擎卡住，一条用例要挂 5 分钟
   才抛，而且挂住期间没有任何输出。
2. **`Thread.join()` 不写 `timeout=`** —— 用例本身就在验证并发加锁，一旦锁上死锁，
   pytest 永久挂住。这类用例最该有超时，因为没有超时的并发测试在死锁时连"失败"
   都不会给你，只给你一个卡住的终端。

这两类都不是"代码错了"，是"错了以后没人知道"。所以用守卫把它们挡在门口。

## 判据为什么用 AST 不用正则

上一轮写生成器隔离守卫时踩过：`assert ".main()" not in body` 被自己的失败提示
字符串判红，`assert "importlib" not in body` 被注释判红。**判断"有没有真的调用"
必须看语法树；字符串只证明"提到过"。**

## 边界

- 只管 `tests/`。生产代码的 `ClientSession` 有自己的超时策略（`core/utils.py`
  的 `_http_request` 恒构造 `ClientTimeout`，`timeout=None` 回落 `settings.timeout`），
  不在这里重复设防。
- 不管 `queue.join()` / `str.join()` / `path.join()` —— 它们不是线程。
  只看"变量是从 `Thread(...)` 赋过来的"那一种。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"

# 扫描门槛：少于这个数说明扫描逻辑坏了（比如路径写错），而不是"没有风险"
MIN_FILES = 400


def _iter_sources(base: Path):
    for path in sorted(base.rglob("*.py")):
        try:
            yield path, path.read_bytes().decode("utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue


def _call_name(node: ast.Call) -> str:
    fn = node.func
    if isinstance(fn, ast.Attribute):
        return fn.attr
    if isinstance(fn, ast.Name):
        return fn.id
    return ""


def _keyword(node: ast.Call, name: str) -> ast.keyword | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw
    return None


def find_unbounded_client_sessions(src: str) -> list[tuple[int, str]]:
    """返回所有缺 `timeout=`（或显式写 `timeout=None`）的 ClientSession 调用点。"""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    out: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _call_name(node) != "ClientSession":
            continue
        kw = _keyword(node, "timeout")
        if kw is None:
            out.append((node.lineno, "缺 timeout="))
        elif isinstance(kw.value, ast.Constant) and kw.value.value is None:
            out.append((node.lineno, "timeout=None 等于没有上限"))
    return out


def find_unbounded_thread_joins(src: str) -> list[tuple[int, str]]:
    """返回所有「线程变量的 join() 无参数且无 timeout」的调用点。"""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []

    thread_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if not isinstance(value, (ast.Call, ast.ListComp, ast.List, ast.Tuple)):
            continue
        # 只要赋值右侧出现过 Thread(...)，就把左侧名字当线程容器
        made = any(
            isinstance(sub, ast.Call) and _call_name(sub) == "Thread"
            for sub in ast.walk(value)
        )
        if made:
            for t in targets:
                if isinstance(t, ast.Name):
                    thread_vars.add(t.id)

    # 关键一步：`for t in ts: t.join()` 里的 `t` 也是线程。
    # 不做这一步，守卫只会检查容器名而放过真正被 join 的循环变量 —— 那正好是
    # 负向对照 `test_thread_join_violation_is_detected` 首版打红的原因
    # （返回 [] 而不是命中）。不变量：循环变量继承 iterable 是不是线程容器。
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if not isinstance(node, (ast.For, ast.AsyncFor)):
                continue
            if not isinstance(node.iter, ast.Name) or node.iter.id not in thread_vars:
                continue
            if isinstance(node.target, ast.Name) and node.target.id not in thread_vars:
                thread_vars.add(node.target.id)
                changed = True

    out: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if not (isinstance(fn, ast.Attribute) and fn.attr == "join"):
            continue
        recv = fn.value
        if not isinstance(recv, ast.Name) or recv.id not in thread_vars:
            continue
        if node.args:
            continue
        kw = _keyword(node, "timeout")
        if kw is None:
            out.append((node.lineno, f"{recv.id}.join() 无 timeout"))
        elif isinstance(kw.value, ast.Constant) and kw.value.value is None:
            out.append((node.lineno, f"{recv.id}.join(timeout=None)"))
    return out


def _collect(finder) -> tuple[list[str], int]:
    hits: list[str] = []
    files = 0
    for path, src in _iter_sources(TESTS):
        files += 1
        rel = path.relative_to(ROOT).as_posix()
        for lineno, why in finder(src):
            hits.append(f"{rel}:{lineno} {why}")
    return hits, files


class TestNoUnboundedWaits:
    def test_no_client_session_without_timeout(self) -> None:
        hits, files = _collect(find_unbounded_client_sessions)
        assert files >= MIN_FILES, (
            f"只扫到 {files} 个测试文件（门槛 {MIN_FILES}）⇒ 扫描路径可能写错了，"
            "先修扫描逻辑，不要把它当成「没有风险」。"
        )
        assert not hits, (
            "`aiohttp.ClientSession()` 不写 timeout= 会吃 aiohttp 默认 total=300s。"
            " 测试指向本地 fixture 服务器，那台没起来时一条用例要挂 5 分钟才抛，"
            " 挂住期间没有任何输出。请补 `timeout=ClientTimeout(total=30)`：\n"
            + "\n".join(f"  {h}" for h in hits)
        )

    def test_no_thread_join_without_timeout(self) -> None:
        hits, files = _collect(find_unbounded_thread_joins)
        assert files >= MIN_FILES, f"只扫到 {files} 个测试文件（门槛 {MIN_FILES}）"
        assert not hits, (
            "线程 join() 无 timeout：用例本身就在验证并发加锁，一旦锁上死锁，"
            " pytest 会永久挂住且不报错。请改成 `join(timeout=30)` 并断言没有 is_alive()：\n"
            + "\n".join(f"  {h}" for h in hits)
        )


class TestGuardHasTeeth:
    """负向对照：判据对真违规必须判红，否则它就是装饰。"""

    def test_client_session_violation_is_detected(self) -> None:
        bad = "async def f():\n    async with ClientSession() as s:\n        pass\n"
        assert find_unbounded_client_sessions(bad) == [(2, "缺 timeout=")]

    def test_client_session_timeout_none_is_detected(self) -> None:
        bad = "async def f():\n    async with ClientSession(timeout=None) as s:\n        pass\n"
        assert find_unbounded_client_sessions(bad) == [(2, "timeout=None 等于没有上限")]

    def test_client_session_with_timeout_passes(self) -> None:
        good = (
            "async def f():\n"
            "    async with ClientSession(timeout=ClientTimeout(total=30)) as s:\n"
            "        pass\n"
        )
        assert find_unbounded_client_sessions(good) == []

    def test_thread_join_violation_is_detected(self) -> None:
        bad = (
            "import threading\n"
            "ts = [threading.Thread(target=f) for _ in range(4)]\n"
            "for t in ts:\n"
            "    t.start()\n"
            "for t in ts:\n"
            "    t.join()\n"
        )
        assert find_unbounded_thread_joins(bad) == [(6, "t.join() 无 timeout")]

    def test_thread_join_with_timeout_passes(self) -> None:
        good = (
            "import threading\n"
            "ts = [threading.Thread(target=f) for _ in range(4)]\n"
            "for t in ts:\n"
            "    t.start()\n"
            "for t in ts:\n"
            "    t.join(timeout=30)\n"
        )
        assert find_unbounded_thread_joins(good) == []

    def test_plain_join_on_non_thread_is_not_flagged(self) -> None:
        """`queue.join()` / `str.join()` 不是线程，不得误报。"""
        src = (
            "q = Queue()\n"
            "q.join()\n"
            "sep = ','\n"
            "sep.join(['a', 'b'])\n"
        )
        assert find_unbounded_thread_joins(src) == []


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
