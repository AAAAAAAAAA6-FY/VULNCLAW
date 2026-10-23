# -*- coding: utf-8 -*-
"""守卫：目录爆破（ffuf）在 -s 静默模式下不得零产出。

缺陷（2026-10-18 standard 轮实测 53 条 finding / 72 端点池只有 18 条）：
  thirdparty/tools.yaml 的 ffuf 条目 default_args: "-c -t 20 -s" 被
  core/tool_registry.py:run_tool 无条件前置到调用方 argv 之前 ⇒ 目录爆破拿到的是
  ffuf 的**静默形态**（逐行只打印命中路径，无 [Status: …] 表格）。而
  directory_ffuf._parse_ffuf_stdout_rows 只认表格正则 ⇒ 一行都匹配不上，
  「📂 [FFUF] 发现目录: 0 条」。

实证（同一 target 127.0.0.1:8090 + 同一字典）：
  · ffuf 直连（无 -s）  → 命中 idor / notes / ssrf / xxe / pom.xml / package.json / guestbook
  · run_ffuf_async（经 run_tool，带 -s）→ 返回 []，日志「发现目录: 0 条」

本守卫只用合成输出（不依赖真实 ffuf / 网络）。
"""

from vulnclaw.modules.vuln_scanner.directory_ffuf import _parse_ffuf_stdout_rows

NL = chr(10)


def test_table_form_still_parsed():
    """负：形态 A（带状态码表格）必须照常解析——不得为修 B 而弄坏 A。"""
    sample = NL.join([
        ":: Progress: [2/2] :: Job [1/1] :: 0 req/sec :: Errors: 0 ::",
        "admin                    [Status: 200, Size: 276794, Words: 6093]",
        "notfound                 [Status: 404, Size: 19, Words: 2]",
    ])
    rows = _parse_ffuf_stdout_rows(sample)
    assert ("admin", 200) in rows
    assert ("notfound", 404) in rows
    assert len(rows) == 2


def test_silent_form_bare_paths_are_parsed():
    """正：形态 B（-s 静默，每行一个命中路径）必须解析出路径，不得零产出。

    这是本轮实证的原始 stdout（rc=0，13 条命中）；status 一律按 200 认定——
    因为 ffuf 只把**匹配（matched）**的条目打进这个形态，404/429 不会出现。
    """
    sample = NL.join([
        ".env",
        ".git/config",
        "composer.json",
        "package.json",
        "package-lock.json",
        "requirements.txt",
        "go.mod",
        "pom.xml",
        "upload_tmp",
        "uploads",
        "files",
        "actuator/env",
        "media/files",
    ])
    rows = _parse_ffuf_stdout_rows(sample)
    got = {r[0] for r in rows}
    want = {
        ".env", ".git/config", "composer.json", "package.json",
        "package-lock.json", "requirements.txt", "go.mod", "pom.xml",
        "upload_tmp", "uploads", "files", "actuator/env", "media/files",
    }
    assert got == want, got
    assert all(st == 200 for _p, st in rows), rows


def test_banner_and_progress_noise_not_treated_as_paths():
    """负：ffuf 的横幅 / 进度行不是命中路径，必须被过滤（否则整屏都是"发现目录"）。"""
    noisy = NL.join([
        " :: Method           : GET",
        " :: Wordlist         : FUZZ: /tmp/wl.txt",
        " :: Matcher          : Response status: 200-299",
        "________________________________________________________",
        " :: Progress: [1/10] :: Job [1/1] :: 0 req/sec :: Errors: 0 ::",
        "idor",
    ])
    rows = _parse_ffuf_stdout_rows(noisy)
    assert [r[0] for r in rows] == ["idor"], rows


def test_empty_inputs_unchanged():
    """负：空输入语义不变（不得因为新分支而抛异常或造出假命中）。"""
    assert _parse_ffuf_stdout_rows("") == []
    assert _parse_ffuf_stdout_rows(None) == []
