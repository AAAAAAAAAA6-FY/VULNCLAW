# -*- coding: utf-8 -*-
"""许可证声明一致性守卫 —— 「元数据声明的许可」必须与「LICENSE 正文」一致。

## 病灶（2026-10-27 实测，来自体检反馈复核）

三处声明不一致，而且是**最坏的一种不一致**：声称有一个例外，正文里没有。

| 位置 | 原声明 | 实际 |
|---|---|---|
| `pyproject.toml` | `AGPL-3.0-or-later WITH Classpath-exception-2.0` | — |
| `README.md` | 「含 Classpath Exception」 | — |
| `LICENSE`（702 行） | — | 全文无 Classpath 条款（大小写不敏感 0 命中） |

这不是学术问题：企业法务看到「声称有例外、正文没有」，会直接判定整个
许可声明不可信并退回采购。而 Classpath Exception 本身是为 **Java 链接**
设计的例外，对 Python 项目无意义。

## 本守卫钉住

1. `pyproject.toml` 的 `license` 字段**不得**声明 `WITH <exception>`，
   除非该 exception 的正文真的在 `LICENSE` 里；
2. README 的 License 行必须与 pyproject 口径一致（不得一边说有例外、一边没有）；
3. LICENSE 必须包含 AGPL 正文（防止有人把整份换掉却忘了改声明）。

## RED 对照

把 pyproject 的 license 改回 `AGPL-3.0-or-later WITH Classpath-exception-2.0`
⇒ 第 1 条红（正文里找不到该 exception 条款）。
"""
from __future__ import annotations

import os
import re

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PYPROJECT = os.path.join(_ROOT, "pyproject.toml")
_README = os.path.join(_ROOT, "README.md")
_LICENSE = os.path.join(_ROOT, "LICENSE")


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _declared_license():
    """取 pyproject 里 license 字段的字符串值（兼容 table 与 SPDX 两种写法）。"""
    text = _read(_PYPROJECT)
    m = re.search(r'^license\s*=\s*\{text\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if m:
        return m.group(1)
    m = re.search(r'^license\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if m:
        return m.group(1)
    return ""


def test_declared_exception_has_actual_text_in_license():
    """声明了 `WITH <exception>` ⇒ LICENSE 正文必须有该例外的**授权条款**。

    ## 为什么要区分「提到」与「条款」（这版是修过的，第一版会假绿）

    第一版只检查 `classpath` 这个词是否出现在 LICENSE 里 —— 结果**恒真**：
    本项目的 LICENSE 末尾有一整段「关于 Classpath Exception 的如实说明」，
    那段在**否定**该例外，却也含 `classpath` 字样 ⇒ 守卫无论声明什么都会绿。

    正确口径：例外必须**真的授予额外权利**，所以正文里要能找到它的
    **授权句式**（"link"/"combine"/"independent modules" 这类，
    或明确的 "Classpath Exception" 条款标题），而不是只出现一个词。

    RED 控制：把 license 改回 `AGPL-3.0-or-later WITH Classpath-exception-2.0`
    ⇒ 本测试红（正文里没有授予该例外的条款）。
    """
    declared = _declared_license()
    assert declared, "pyproject.toml 找不到 license 字段 —— 本守卫失去作用对象"
    if " WITH " not in declared.upper():
        return  # 没有声明例外，无需交叉验证
    exc = declared.split("WITH", 1)[1].strip()
    exc_name = re.split(r"[-.]\d", exc)[0].strip().lower()
    license_text = _read(_LICENSE).lower()

    # ① 例外名本身要出现
    if exc_name not in license_text:
        raise AssertionError(
            f"pyproject 声明了例外 `{exc}`，但 LICENSE 正文里连 `{exc_name}` "
            f"都搜不到 ⇒ 「只在元数据里存在、正文里没有」的例外，"
            f"法律上不产生任何授权。")

    # ② 还必须能找到**授予**该例外的条款（不是仅仅提到它）
    #    以 Classpath Exception 为例，其正文核心是允许把库与独立模块
    #    链接/组合而不触发 copyleft。这里检查这些授权语汇。
    _GRANT_PHRASES = (
        "linking this library",          # Classpath Exception 原文句式
        "combine or link",               # 同上（组合/链接）
        "independent modules",           # 同上（独立模块）
        "classpath exception",           # 条款标题本身
    )
    if exc_name.startswith("classpath"):
        granted = any(p in license_text for p in _GRANT_PHRASES)
        # 「classpath exception」出现在**否定段**里不算授权 —— 排除掉
        # 「关于 ... 的如实说明」这种段落
        if "如实说明" in license_text or "不成立" in license_text:
            # 本项目 LICENSE 里那段是**否定**该例外存在的说明，不能当作条款
            _denial = license_text.split("如实说明")[-1]
            granted = any(p in _denial for p in _GRANT_PHRASES[:3])
        assert granted, (
            f"pyproject 声明了 `{exc}`，但 LICENSE 正文里找不到**授予**该例外的条款 "
            f"（只有名词出现不够 —— 本项目那段「如实说明」是在**否定**它）。\n"
            f"两条路选一条：① 把例外条款正文补进 LICENSE；② 从声明里删掉例外。")


def test_readme_license_line_matches_pyproject():
    """README 的 License 行不得与 pyproject 口径相反。

    允许 README 写得更详细（例如说明「不含 Classpath Exception」），
    但不允许 pyproject 说没有例外、README 说有。
    """
    declared = _declared_license()
    has_exception = " WITH " in declared.upper()
    readme = _read(_README)
    line = ""
    for ln in readme.splitlines():
        if "License:" in ln or "License:" in ln.replace(" ", ""):
            line = ln
            break
    assert line, "README 找不到 License 行 —— 本守卫失去作用对象"
    # 必须区分「含 Classpath」与「**不含** Classpath」—— 后者是在如实更正，
    # 不能被判成矛盾（否则守卫会逼人删掉正确的说明）。
    _NEGATED = ("不含", "不包含", "无 ", "without", "NOT ")
    mentions = re.search(r"Classpath", line, re.I)
    if not mentions:
        return
    negated = any(n.lower() in line.lower() for n in _NEGATED)
    claims_exception = not negated
    if claims_exception:
        assert has_exception, (
            "README 说含 Classpath Exception，但 pyproject 的 license 字段里没有 "
            "⇒ 两处口径矛盾（企业法务会因此退回采购）")


def test_license_file_contains_agpl_body():
    """LICENSE 必须真的是 AGPL 正文（防止整份被换掉而声明没改）。"""
    text = _read(_LICENSE)
    assert "GNU AFFERO GENERAL PUBLIC LICENSE" in text.upper(), (
        "LICENSE 里找不到 AGPL 标题 —— 文件被换掉了？")
    assert "Version 3, 19 November 2007" in text, (
        "LICENSE 不是 AGPL v3 正文（版本行缺失）")
    assert len(text.splitlines()) > 400, (
        f"LICENSE 只有 {len(text.splitlines())} 行，AGPL v3 正文约 660+ 行 "
        f"⇒ 疑似被截断或替换")


def test_thirdparty_gpl_coupling_is_documented():
    """LICENSE 必须写明 thirdparty 里 GPL 工具的**进程边界**结论。

    这是本项目许可风险的关键事实：sqlmap/nikto/OneForAll 是 GPL，
    但通过 subprocess 以独立进程调用属于聚合，不触发传染。
    如果这条结论没写下来，下一个人很可能直接把 GPL 工具改成 import。
    """
    text = _read(_LICENSE)
    assert "subprocess" in text.lower(), (
        "LICENSE 未写明 thirdparty GPL 工具是通过 subprocess 进程边界调用的 "
        "⇒ 后人可能误以为可以直接 import，从而把项目拖成 GPL")
    assert "GPL" in text, "LICENSE 未提及 thirdparty 的 GPL 工具"
