"""P2（FIXTURE_HEALTH 重生成暴露）—— mock `when` 条件语法的静默失配缺陷。

病灶
----
`_when_matches` 解析 `name~正则` 时，`re.match(r"([A-Za-z0-9_\\-]+)\\s*(=|~)\\s*(.+)$")`
的第三组把**正则文本前的多余字符**一并吞掉。实测：

    when: "q~=^x$"          # 想表达「参数 q 恰为 x」
    ⇒ name="q", op="~", want="=^x$"     # `=` 被吞进正则
    ⇒ re.search("=^x$", "x") 永不命中  ⇒ **静默失配**

mock 拿不到 when 匹配就落到兜底响应 ⇒ fixture 写的"干净基线"静默变成"带 marker
的攻击响应" ⇒ deep_chimera 六个 case 全 BAD（4 正例判不出 + 2 负例误检出），
而且**没有任何报错** —— 这正是本项目反复出现的「声明≠现实」同族缺陷。

本守卫钉住
----------
1. `name~=正则`（带多余 `=` 前缀）**必须命中或显式报错**，不得静默失配 ——
   现实里作者想写的就是 `name~正则`，`=` 是笔误；解析器对"看起来想写正则
   却被前缀污染"的输入要有确定行为；
2. `name~正则` / `name=子串` / `header:Name=值` 三种既有语法不得回归；
3. RED 对照：把解析器退化成"want 原样吞" ⇒ 守卫 1 红。
"""
from __future__ import annotations

import pathlib
import sys


_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SCRIPTS = _ROOT / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

import benchmark  # noqa: E402


# ---------------------------------------------------------------------------
# 1. 既有三语法（回归基线）
# ---------------------------------------------------------------------------
def test_param_regex_syntax():
    """`name~正则`：子串正则命中参数值。"""
    assert benchmark._when_matches("q~^x$", {"q": ["x"]}) is True
    assert benchmark._when_matches("q~^x$", {"q": ["%253Cimg"]}) is False
    assert benchmark._when_matches("q~img", {"q": ["%253Cimg"]}) is True


def test_param_substr_syntax():
    """`name=子串`：子串包含。"""
    assert benchmark._when_matches("username=admin", {"username": ["admin"]}) is True
    assert benchmark._when_matches("username=admin", {"username": ["ghost"]}) is False


def test_header_syntax():
    """`header:Name=值`：不分大小写。"""
    assert benchmark._when_matches("header:X-Forwarded-Host=evil", {}, {"x-forwarded-host": "evil-cache"}) is True
    assert benchmark._when_matches("header:X-Forwarded-Host=evil", {}, {"x-forwarded-host": "clean"}) is False


# ---------------------------------------------------------------------------
# 2. 病灶：`name~=正则` 的静默失配
# ---------------------------------------------------------------------------
def test_regex_with_stray_equals_prefix_is_not_silently_broken():
    """`q~=^x$` 不得静默失配。

    作者意图（对照仓库内全部 when 用法）：`name~=正则` 与 `name~正则` 同义，
    `=` 是笔误。解析器当前把它解析成 want="=^x$" ⇒ 永不命中 ⇒ 静默落到兜底
    响应 ⇒ fixture 声明与现实脱节且无任何报警。

    两种可接受实现（任一即可）：
      a) 解析时剥掉 want 开头的多余 `=`（把笔误修成正确语义）；
      b) 无法识别的 when 直接抛 ValueError（fail-fast，别让 fixture 假装在工作）。
    当前实现两者都不是 ⇒ 红。
    """
    # a) 剥前缀后应命中
    ok_a = benchmark._when_matches("q~=^x$", {"q": ["x"]}) is True
    # b) 或 fail-fast 抛错
    ok_b = False
    try:
        benchmark._when_matches("q~=^x$", {"q": ["x"]})
    except ValueError:
        ok_b = True

    assert ok_a or ok_b, (
        "`when: \"q~=^x$\"` 被解析成 want=\"=^x$\" ⇒ re.search 永不命中 ⇒ 静默失配。"
        "实测后果：deep_chimera 六个 case 全 BAD（基线被 marker 污染），零报错。"
        "修法：剥掉 want 开头的笔误 `=`，或对无法识别的 when 抛 ValueError。"
    )


def test_stray_equals_on_substr_form_still_matches_literal():
    """`name==x`（想写子串却多打一个 =）：子串语义下 want="=x" 匹配值含 = 的串。

    这是子串语义的**固有行为**（`username=admin` 是"包含 admin"不是"等于"），
    与正则形态的笔误不同 —— 子串形态下多余 = 只是变成了更长的子串，仍可命中
    含该子串的值。这里钉的是"不得把子串形态也改成剥前缀"⇒ 防止修 regex 笔误时
    顺手改变子串语义。
    """
    # want="=x"，值 "param=x" 含 "=x" ⇒ 命中（子串语义）
    assert benchmark._when_matches("k==x", {"k": ["param=x"]}) is True
