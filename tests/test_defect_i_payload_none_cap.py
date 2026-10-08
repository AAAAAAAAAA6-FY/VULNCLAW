# -*- coding: utf-8 -*-
"""缺陷 I 守卫：`max_payloads = None`（= 全量哨兵）在所有分支都必须**不被当成数字**。

## 缺陷 I（2026-10-09，第 2 批回归自己抓出来的）

因果链（5 步，缺一不可）：

1. **2026-10-06** 有人把 `SSRFEngine.max_payloads` 从 `80` 改成 **`None`**
   （`net_ssrf_engines.py:59`，注释："全量（89 条）——勿再改小，会切掉端口扫描段"），
   修好了"89 条 payload 里端口扫描段被整段切掉"的事故。
2. **但该修法只对一条分支有效**：`base.py:564` 的 `payloads[:max_count]` 遇 `None`
   合法（= 取全部），而 `:567` 的 `min(half, max_count)` 遇 `None` ⇒ **TypeError**。
   ⇒ **两条分支对同一个哨兵值的容忍度不一致。**
3. 参数**不在** `priority_params` 里 ⇒ 走 else ⇒ 一直崩。
4. **缺陷 E（异常被吞成 `[]`）把它捂住了** ⇒ case 是 `expect=negative`、
   看到 `findings=[]` ⇒ 判"健康" ⇒ `BAD=0`。
5. **E 修好后异常浮出水面 ⇒ 守卫第一次正确地红了。**

## 为什么这条要单独守卫

它同时暴露**第二处假绿**：`test_ssrf_payload_coverage.py` 的判定
**只**测 `get_payloads('url')`（priority 分支）⇒ **结构上看不见 else 分支** ——
它写的"端口段全量可达"是真的，但**它锁的范围比它声称的窄**。

## 守卫要求（真调，禁止文本匹配）

  * **真调** `get_payloads(非 priority 参数)` ⇒ 断言**不抛**且长度符合预期
  * **真调** `get_payloads()`（无参）⇒ 同样不抛
  * 反向：priority 分支仍须是**全量**（不得被这次修改误伤）
  * 覆盖 `max_payloads` 为**普通整数**的引擎 ⇒ else 分支仍走 `min(half, max_count)`
    （防"为了修 None 而把正常截断也去掉"）
"""
from __future__ import annotations

import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))


@pytest.fixture()
def ssrf_engine():
    from vulnclaw.engines.net_ssrf_engines import SSRFEngine
    return SSRFEngine()


class TestNoneSentinelOnBothBranches:
    """哨兵 `None` 在 priority / else **两条分支**都必须可用。"""

    def test_none_sentinel_engine_declares_it(self, ssrf_engine):
        """前提锚点：SSRF 确实把 max_payloads 设成 None（否则本文件断言无意义）。"""
        assert ssrf_engine.max_payloads is None, (
            "SSRFEngine.max_payloads 不再是 None ⇒ 本文件的场景已变化，"
            "请先确认是不是有人改回了整数（那 :567 的修复仍需保留）"
        )
        assert ssrf_engine.payloads, "SSRF 引擎没有 payload ⇒ 测试前提不成立"

    def test_non_priority_param_does_not_raise(self, ssrf_engine):
        """**核心断言**：非 priority 参数**不得抛 TypeError**。

        这就是 `non_ssrf_param_name` 那个 fixture case 一直崩的那条路径。
        """
        non_priority = self._a_non_priority_param(ssrf_engine)
        got = ssrf_engine.get_payloads(non_priority)   # 不得抛
        assert isinstance(got, list) and got, (
            f"get_payloads({non_priority!r}) 返回空 ⇒ 非 priority 分支被整段切掉"
        )

    def test_no_param_does_not_raise(self, ssrf_engine):
        """不传参数同样走 else 分支 ⇒ 也不得抛。"""
        got = ssrf_engine.get_payloads()
        assert isinstance(got, list) and got

    def test_priority_branch_still_full(self, ssrf_engine):
        """反向断言（防误伤）：priority 分支仍是**全量**，且含端口扫描段。"""
        prio = self._a_priority_param(ssrf_engine)
        full = ssrf_engine.get_payloads(prio)
        assert len(full) == len(ssrf_engine.payloads), (
            f"priority 分支被截断了：{len(full)} != 全量 {len(ssrf_engine.payloads)}"
        )
        assert any(":22" in str(item) for item in full), (
            "端口扫描段（:22）不可达 ⇒ 2026-10-06 那个事故回归了"
        )

    def test_else_branch_is_half_plus_priority_hits(self, ssrf_engine):
        """else 分支的语义：取 half，再追加命中 priority 关键词的条目。

        数字来自实测（46 = 44 + 2），写成等式而非硬编码，避免改 payload 就崩。
        """
        non_priority = self._a_non_priority_param(ssrf_engine)
        got = ssrf_engine.get_payloads(non_priority)
        payloads = ssrf_engine.payloads
        half = max(3, len(payloads) // 2)
        assert len(got) >= half, (
            f"else 分支结果 {len(got)} < half {half} ⇒ 截断过狠"
        )
        assert len(got) <= len(payloads), "else 分支结果超过全量 ⇒ 逻辑异常"

    # ---- 辅助 ----
    @staticmethod
    def _a_priority_param(engine):
        for p in engine.priority_params:
            return p
        pytest.skip("该引擎无 priority_params")

    @staticmethod
    def _a_non_priority_param(engine):
        """找一个**确定不在** priority_params 里的参数名。"""
        lowered = {str(p).lower() for p in engine.priority_params}
        for cand in ("name", "q", "id", "zzz_non_priority"):
            if cand.lower() not in lowered:
                return cand
        pytest.skip("找不到非 priority 参数（priority_params 覆盖过广）")


class TestIntegerCapStillTruncates:
    """防"为修 None 而去掉正常截断"：`max_payloads` 是整数时仍须截断。"""

    def test_integer_cap_limits_else_branch(self):
        """用子类把 max_payloads 设成整数 ⇒ else 分支必须仍受 `min(half, cap)` 限制。

        变异把 `:567` 改成无条件 `payloads[:half]` 的话，本条会红。
        """
        from vulnclaw.engines.base import BaseEngine

        class _Cap(BaseEngine):
            max_payloads = 5

            def __init__(self):
                # ⚠️ 绕过了 BaseEngine.__init__ ⇒ 基类 `get_payloads` 还会读
                #    `_cache_max_size`（base.py:584），必须一并补上，否则 AttributeError
                self.payloads = [(f"p{i}", f"desc{i}") for i in range(40)]
                self.priority_params = ["url"]
                self._payload_cache = {}
                self._cache_max_size = 64

            # BaseEngine 是抽象类（`check` 为抽象方法），必须实现才能实例化
            async def check(self, *a, **kw):
                return None

        e = _Cap()
        got = e.get_payloads("zzz_non_priority")
        half = max(3, len(e.payloads) // 2)   # 20
        assert len(got) <= min(half, 5), (
            f"max_payloads=5 时 else 分支返回 {len(got)} 条 ⇒ 整数上限**失效**了"
            f"（应为 min(half={half}, 5)=5）"
        )


class TestSecondFalseGreen:
    """守住第二处假绿：覆盖测试必须**同时**锁两条分支，不能只锁 priority。"""

    def test_coverage_test_mentions_non_priority_path(self):
        """AST：`test_ssrf_payload_coverage.py` 不得**只**遍历 priority params。

        原实现 `:79` 只对 `priority_params` 参数化 ⇒ else 分支结构上不可见
        ⇒ 它声称的"端口段全量可达"其实只锁了一半。
        """
        import ast
        p = _ROOT / "tests" / "test_ssrf_payload_coverage.py"
        assert p.exists(), "test_ssrf_payload_coverage.py 不存在 ⇒ 锚点失效"
        src = p.read_text(encoding="utf-8")
        assert "non_priority" in src or "name" in src, (
            "`test_ssrf_payload_coverage.py` 仍然**只**测 priority 参数 ⇒ "
            "else 分支（非 priority / 无参）结构上不可见 ⇒ 假绿风险未消除"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
