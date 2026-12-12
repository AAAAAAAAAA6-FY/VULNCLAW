# -*- coding: utf-8 -*-
"""benchmark._run_case 的 mock「缝」—— 必须装到**所有持有 async_* 引用的已加载模块**。

## 病灶（Lead 实测定位，2026-10-26）

`_run_case` 旧实现只 patch **引擎自己模块**里的 `async_get`：

    mod = importlib.import_module(module_name)   # 引擎所在模块
    mod.async_get = fake

但 `from vulnclaw.core.utils import async_get` 是**模块级绑定** —— 谁 import，
谁就持有自己那一份引用。两跳调用链完全绕过 mock：

    engine.check() → vulnclaw.core.scanner.safe_request
                   → **scanner 模块级 async_get**（scanner.py:29 就是那个 import）

实测（修前）：`fixture_health_check.py --only dotnet_deserialization` 里
`dotnet_error_echo` 每个 payload 4 次 "Cannot connect to host 127.0.0.1:8080"
（重试 × ~3s）⇒ 撞 60s 墙钟闸 ⇒ GATED=1、整轮 65.4s。修后同命令 1.36s、GATED=0。

## 本守卫钉住（**行为**断言，不是源码文本断言）

1. `_run_case` 执行期间 `vulnclaw.core.scanner.async_get` **确实被换成 fake**，
   且该 fake **真的被调用过**（fake 自带 `.calls` 记录，URL 在里面）；
2. 执行后 `scanner.async_get` / `utils.async_get` 恢复为**同一个原对象**（`is`）；
3. 一个「走 safe_request」的最小假引擎拿到的是 **mock 响应**，不是真实网络；
4. 异常路径同样恢复；
5. 不留**僵尸 mock**：任何 `vulnclaw.*` 模块都不再持有本次的 fake；
6. **RED 对照**（运行时行为级）：把缝缩回「只 patch 引擎模块」后，同一个假引擎
   拿不到 mock ⇒ 证明上面几条真的有牙齿。

为什么 RED 用运行时缩缝、而不是改源码再改回来：`_seam_target_modules` 是本模块
唯一的「装给谁」决策点，用 monkeypatch 把它缩回旧语义即可复现原缺陷，且**不需要**
在测试运行期间改仓库文件（并发写入者场景下改文件是危险的）。
"""
from __future__ import annotations

import asyncio
import os
import sys
import uuid

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "src"), os.path.join(_ROOT, "scripts"), _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import benchmark  # noqa: E402 - 必须先于 vulnclaw 导入（它内部会 setdefault 环境）
import vulnclaw.core.scanner as scanner  # noqa: E402
import vulnclaw.core.utils as utils  # noqa: E402

_VERBS = ("async_get", "async_post", "async_put", "async_delete", "async_options", "async_head")
_MOCK_MARKER = "SEAM_MOCK_HIT"


class _TwoHopEngine:
    """最小假引擎：check() **只**通过 `safe_request` 发请求（= 两跳调用链）。

    故意不持有 `async_get`：它的一切 HTTP 都经由 scanner 模块，所以只有
    「scanner 模块里的那份 async_get 被换掉」才能让 mock 生效 —— 这正是被测的缝。

    记录：
      - `seen_async_get`：进入 check 时 scanner 模块里那份 async_get（应当已是 fake）；
      - `seen_calls`：safe_request 返回后该对象的 `.calls` 快照（证明**真被调用过**）。
    """

    def __init__(self):
        self.seen_async_get = None
        self.seen_calls = None

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        from vulnclaw.core.scanner import safe_request

        self.seen_async_get = scanner.async_get
        resp = await safe_request(url, session, method="GET", timeout=5)
        self.seen_calls = list(getattr(self.seen_async_get, "calls", []) or [])
        status, text, _headers = resp if resp else (0, "", {})
        if _MOCK_MARKER in str(text):
            return {
                "type": "seam_probe",
                "title": "两跳调用链命中 mock",
                "evidence": str(text),
                "status": status,
            }
        return None


class _BoomAfterSeamEngine(_TwoHopEngine):
    """记录完 seam 后**抛异常** —— 用来验证异常路径也恢复。"""

    async def check(self, *a, **kw):
        self.seen_async_get = scanner.async_get
        raise RuntimeError("case 内部崩溃（测试构造，验证异常路径恢复）")


def _spec(url_path: str) -> dict:
    """构造一个走 check 的 case。URL 带 uuid ⇒ 避开 safe_request 的 300s 响应缓存。"""
    token = uuid.uuid4().hex[:10]
    return {
        "id": f"seam_{token}",
        "method": "check",
        # 引擎模块随便给一个**真实**的 vulnclaw 模块（旧实现只 patch 它 ⇒ 缝就在这里漏）
        "module": "vulnclaw.engines.base",
        "url": f"http://127.0.0.1:9{url_path}?probe={token}",
        "param": "probe",
        "normal_resp": [200, "", {}],
        "responses": {
            url_path: {"status": 200, "body": _MOCK_MARKER},
        },
        # RED 场景下真的会发网（127.0.0.1:9 = discard，连接立即被拒）⇒ 别让重试拖时间。
        "case_timeout_s": 20,
    }


@pytest.fixture()
def loop():
    lp = asyncio.new_event_loop()
    try:
        yield lp
    finally:
        lp.close()


# =====================================================================
# 1) scanner 模块里的 async_get 被替换（且在调用时被真正用到）+ 执行后恢复
# =====================================================================

def test_run_case_patches_scanner_module_async_get(loop):
    """`vulnclaw.core.scanner.async_get` 必须**在执行期间**被换成 fake，事后恢复原对象。"""
    original_scanner_get = scanner.async_get
    original_utils_get = utils.async_get

    engine = _TwoHopEngine()
    benchmark._run_case(_spec("/seam-probe"), engine, loop)

    assert engine.seen_async_get is not None, "check() 没跑到（测试自身有问题）"
    assert engine.seen_async_get is not original_scanner_get, (
        "`vulnclaw.core.scanner.async_get` 在 case 执行期间**没有**被替换 ⇒ "
        "两跳调用链（engine → safe_request → scanner.async_get）绕过 mock、真发网。"
        "这正是本次修的「缝」缺陷。"
    )
    assert hasattr(engine.seen_async_get, "calls"), (
        "scanner.async_get 换上的对象不像 benchmark 的 fake（缺 `.calls`）⇒ 装错了东西"
    )
    assert any("/seam-probe" in c for c in (engine.seen_calls or [])), (
        "fake 装上了但**没被调用过** —— safe_request 走的是别的通道，"
        f"实际调用记录={engine.seen_calls!r}"
    )

    # 恢复：必须是**同一个对象**（`is`，不是"等价实现"）
    assert scanner.async_get is original_scanner_get, (
        "执行后 `vulnclaw.core.scanner.async_get` 未恢复原对象 ⇒ mock 泄漏到后续 case"
    )
    assert utils.async_get is original_utils_get, (
        "执行后 `vulnclaw.core.utils.async_get` 未恢复原对象 ⇒ mock 泄漏到后续 case"
    )


def test_two_hop_engine_gets_mock_response_not_real_network(loop):
    """走 safe_request 的引擎必须拿到 fixture 里的 mock 响应（而不是真实网络结果）。"""
    spec = _spec("/seam-body")
    engine = _TwoHopEngine()
    findings = benchmark._run_case(spec, engine, loop)

    assert findings, (
        "两跳引擎没产出 finding ⇒ mock 没命中（safe_request 走的是 scanner 模块里"
        "那份真 async_get，连 127.0.0.1:9 会连接被拒）"
    )
    blob = " ".join(str(f.get(k) or "") for f in findings for k in ("title", "evidence"))
    assert _MOCK_MARKER in blob, f"finding 里没有 mock 标记 ⇒ 拿到的是别的响应：{blob[:200]!r}"
    assert spec.get("_request_count", 0) >= 1, (
        "spec['_request_count'] 为 0 ⇒ fake 的 calls 没被记到（统计口径失效）"
    )


# =====================================================================
# 2) 异常路径也恢复
# =====================================================================

def test_exception_path_restores_seam(loop):
    """`check()` 抛异常 ⇒ `_run_case` 重新抛出，且 seam **仍然**恢复。"""
    original_scanner_get = scanner.async_get
    original_scanner_post = scanner.async_post

    with pytest.raises(RuntimeError):
        benchmark._run_case(_spec("/seam-boom"), _BoomAfterSeamEngine(), loop)

    assert scanner.async_get is original_scanner_get, (
        "异常路径没恢复 `scanner.async_get` ⇒ 后续 case 全部被污染"
    )
    assert scanner.async_post is original_scanner_post, (
        "异常路径没恢复 `scanner.async_post` ⇒ 后续 case 全部被污染"
    )


# =====================================================================
# 3) 不留僵尸 mock（任何 vulnclaw.* 模块都不得持有本次的 fake）
# =====================================================================

def test_no_zombie_mock_left_in_any_vulnclaw_module(loop):
    """跑完后，任何 `vulnclaw.*` 模块的 6 个动词都不得还是 benchmark 的 fake。

    `.calls` 是 `_make_fake_async_get/_post` 的私有标记，真函数没有它 ⇒ 用它识别
    "仍被 mock 占着"的模块，不依赖具体 fake 对象身份。
    """
    benchmark._run_case(_spec("/seam-zombie"), _TwoHopEngine(), loop)

    leftovers = []
    for name, module in list(sys.modules.items()):
        if module is None or not (name == "vulnclaw.core.utils" or name.startswith("vulnclaw.")):
            continue
        for verb in _VERBS:
            if not hasattr(module, verb):
                continue
            value = getattr(module, verb)
            if hasattr(value, "calls") and verb in ("async_get", "async_post"):
                leftovers.append(f"{name}.{verb}")
    assert not leftovers, (
        "执行后仍有模块被 mock 占着（僵尸 mock，会污染后续 case 的 fixture 数据）："
        + ", ".join(sorted(leftovers)[:12])
    )


# =====================================================================
# 4) 第二类缝：模块在 case **执行期间**才被首次 import
# =====================================================================
# 引擎里 `from vulnclaw.core.scanner import safe_request` 是**函数体内**导入
# （base.py:1073/1395/1454、dotnet_deserialization.py:194/239…）。若 scanner 尚未
# 加载，它会带着**当时**的 utils.async_get 完成绑定 —— 也就是我们装进去的 fake。
# 这种模块不在 `_seam_saved` 快照里，只能靠 finally 的兜底清扫收拾；漏了就是
# **僵尸 mock**（下一个 case 的 fixture 数据不同，却仍命中上一个 case 的假响应）。
# 必须在**干净子进程**里测：pytest 进程里 scanner 早被 import 过了，测不到这条路径。

_DEFERRED_IMPORT_PROBE = r'''
import sys
sys.path.insert(0, sys.argv[1] + "/src")
sys.path.insert(0, sys.argv[1] + "/scripts")
import asyncio
import importlib
import benchmark
import vulnclaw.core.utils as utils

orig = utils.async_get

# 找一个「模块级持有 async_get、且当前**尚未加载**」的 vulnclaw 模块 ——
# 它会在 case 执行期间被首次 import，从而绑定到装进去的 fake（这就是第二类缝）。
CANDIDATES = (
    "vulnclaw.core.exploit_verify",
    "vulnclaw.ai.tools",
    "vulnclaw.ai.dispatcher",
    "vulnclaw.core.vulnspec.runner",
    "vulnclaw.modules.collectors",
)
picked = None
for name in CANDIDATES:
    if name in sys.modules:
        continue
    try:
        probe = importlib.import_module(name)
    except Exception:
        continue
    if hasattr(probe, "async_get"):
        picked = name
        # 立刻卸掉，让它回到「未加载」，交给 case 期间的延迟 import
        del sys.modules[name]
        break
if picked is None:
    print("SKIP=1")
    raise SystemExit(0)

class _DeferredImportEngine:
    """check() 里首次 import `picked`（模拟引擎内的函数体惰性导入）。"""

    def __init__(self):
        self.bound_to_fake = None

    async def check(self, url, param, normal_resp, parsed_query, session, **kw):
        mod = importlib.import_module(picked)
        self.bound_to_fake = bool(hasattr(getattr(mod, "async_get", None), "calls"))
        return {"type": "deferred_import_probe", "title": "ok"}

spec = {
    "id": "deferred", "method": "check",
    "module": "vulnclaw.engines.base",
    "url": "http://127.0.0.1:8080/deferred",
    "param": "p", "normal_resp": [200, "", {}],
    "responses": {"/deferred": {"status": 200, "body": "ok"}},
}
eng = _DeferredImportEngine()
loop = asyncio.new_event_loop()
findings = benchmark._run_case(spec, eng, loop)
loop.close()

mod = sys.modules.get(picked)
print("SKIP=0")
print("PICKED=%s" % picked)
print("HIT=%d" % len(findings))
print("BOUND_TO_FAKE_DURING_CASE=%d" % bool(eng.bound_to_fake))
print("UTILS_RESTORED=%d" % (utils.async_get is orig))
print("LATE_MODULE_LOADED=%d" % (mod is not None))
if mod is not None:
    print("LATE_MODULE_RESTORED=%d" % (getattr(mod, "async_get", None) is orig))
    print("LATE_MODULE_ZOMBIE=%d" % bool(hasattr(getattr(mod, "async_get", None), "calls")))
else:
    print("LATE_MODULE_RESTORED=1")
    print("LATE_MODULE_ZOMBIE=0")
'''


def test_module_imported_during_case_does_not_keep_zombie_mock():
    """case 执行期间首次 import 的模块，跑完不得残留 fake。"""
    import subprocess

    env = dict(os.environ)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "TEMP": os.path.join(_ROOT, "_runtime_cache", "tmp"),
        "TMP": os.path.join(_ROOT, "_runtime_cache", "tmp"),
        "TMPDIR": os.path.join(_ROOT, "_runtime_cache", "tmp"),
        "AI_PROBE_ENABLED": "0",
    })
    proc = subprocess.run(
        [sys.executable, "-P", "-c", _DEFERRED_IMPORT_PROBE, _ROOT],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=_ROOT, env=env, timeout=300,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    assert proc.returncode == 0, (
        "子进程探测失败：\nSTDOUT:\n%s\nSTDERR:\n%s"
        % (proc.stdout[-3000:], proc.stderr[-3000:])
    )
    kv = {}
    for line in proc.stdout.splitlines():
        if "=" in line and line.split("=", 1)[0].isupper():
            key, _val = line.split("=", 1)
            kv[key] = _val.strip()
    assert kv.get("SKIP") == "0", (
        "找不到「模块级持有 async_get 且尚未加载」的候选模块 ⇒ 本用例无法验证延迟导入，"
        f"需要更新候选列表。原始输出={kv!r}"
    )
    assert kv.get("BOUND_TO_FAKE_DURING_CASE") == "1", (
        "延迟 import 的模块在 case 执行期间**没有**绑到 fake ⇒ 前置条件不成立"
        f"（装 mock 与 import 的顺序变了？）。原始输出={kv!r}"
    )
    assert kv.get("HIT") == "1", "延迟 import 场景下 case 没跑通"
    assert kv.get("UTILS_RESTORED") == "1", "延迟 import 场景下 utils.async_get 未恢复"
    assert kv.get("LATE_MODULE_LOADED") == "1", "前置条件失败：延迟模块没被 import"
    assert kv.get("LATE_MODULE_RESTORED") == "1", (
        "case 执行期间首次 import 的模块未恢复原对象 ⇒ 后续 case 被污染"
    )
    assert kv.get("LATE_MODULE_ZOMBIE") == "0", (
        "case 执行期间首次 import 的模块**仍持有 fake**（僵尸 mock）⇒ "
        "下一个 case 的 fixture responses 不同，却仍会命中上一个 case 的假响应"
    )


# =====================================================================
# 5) RED 对照：把缝缩回「只 patch 引擎模块」⇒ 上面几条必须红
# =====================================================================

def test_red_control_seam_limited_to_engine_module_breaks_mock(loop, monkeypatch):
    """RED：只 patch 引擎模块时，两跳引擎拿不到 mock —— 证明守卫有牙齿。

    实现方式：把 `benchmark._seam_target_modules` 换成旧语义（只返回引擎模块），
    其余代码路径完全不变。若此时守卫测试**仍然**通过，说明它测不到缝。
    """
    import importlib

    def _old_semantics(engine_module_name):
        if not engine_module_name:
            return []
        return [(engine_module_name, importlib.import_module(engine_module_name))]

    monkeypatch.setattr(benchmark, "_seam_target_modules", _old_semantics)

    original_scanner_get = scanner.async_get
    engine = _TwoHopEngine()
    findings = benchmark._run_case(_spec("/seam-red"), engine, loop)

    # 旧语义下 scanner 模块那份**没被换**
    assert engine.seen_async_get is original_scanner_get, (
        "RED 对照失效：缩缝后 scanner.async_get 居然还是被换了 ⇒ 缩缝没生效，"
        "这个对照证明不了任何事"
    )
    assert not findings, (
        "RED 对照失效：只 patch 引擎模块时两跳引擎**仍**拿到了 mock ⇒ "
        "说明这条路径根本没经过 scanner 模块，守卫测的不是那条缝"
    )
    # 恢复必须仍然正确（缩缝不应破坏恢复逻辑）
    assert scanner.async_get is original_scanner_get
    print("[RED CONTROL] 缩缝到「只 patch 引擎模块」⇒ scanner.async_get 未被替换、"
          "两跳引擎零 finding ⇒ 第 1/2 节的断言会红（有牙齿）")
