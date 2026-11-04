#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""SAST 适配器静默失能探针（2026-10-06）

核验 `docs/records/CODE_SECURITY_REVIEW_20261006.md` §4 的缺陷：
**被 gitignore 的目标目录会被 semgrep 扫成 0 条，但适配器打印 ✅。**

设计要点（都是踩过的坑，勿删）
------------------------
1. **阳性对照必须做**：同一规则、同一目录，唯一变量是 `--no-git-ignore`。
   只跑一次「0 条」无法区分「代码没漏洞」和「扫不到文件」。
2. **规则文件不能放进被扫目录**：semgrep 会排除规则文件所在目录
   ⇒ 放一起会得到 `Nothing to scan`，看起来像工具坏了。
3. **探针目录必须真的被 gitignore**：用 `git check-ignore -v` 确认，
   否则测的是普通目录，结论无效（本脚本第一件事就是校验这点）。
4. **CLI 与适配器要分别跑**：只跑适配器无法排除"工具本身没输出"。

用法
----
    ./venv/Scripts/python.exe scripts/_probe_sast_silent_loss.py
退出码 0 = 缺陷已复现（符合预期）；1 = 未复现或环境不符，结论不可信。
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# ⚠️ 必须在 import vulnclaw 任何模块**之前**设好：
# `settings` 在导入时读取 .env，ENABLE_SAST=0 会在导入期就把 SAST 关掉。
# 若在 import 之后才设，适配器会因为「配置关闭」而返回 0 条——
# 那样探针就是**因为错误的原因通过**（假阳性），结论无效。
os.environ["ENABLE_SAST"] = "1"

RULE = """
rules:
  - id: probe-injection
    languages: [python]
    severity: ERROR
    message: probe
    patterns:
      - pattern: $CUR.execute("..." + $X)
"""
SAMPLE = 'def q(c, u):\n    cur = c.cursor()\n    cur.execute("SELECT * FROM t WHERE n=" + u)\n'


def find_semgrep() -> str | None:
    """定位 semgrep：优先项目权威解析器，再退PATH。"""
    try:
        from vulnclaw.core.utils import get_tool_path
        p = get_tool_path("semgrep")
        if p:
            return p
    except Exception:  # noqa: BLE001 - [probe] 探测脚本：目标不可达即结论本身
        pass
    return shutil.which("semgrep")


def run_cli(semgrep: str, rules: str, target: str, extra: list[str]) -> int:
    out = os.path.join(target, "..", "_cli_out.json")
    cmd = [semgrep, "scan", "--json", "--output", out, "--config", rules, *extra, target]
    subprocess.run(cmd, capture_output=True)
    if not os.path.exists(out):
        return -1
    data = json.loads(Path(out).read_text(encoding="utf-8"))
    return len(data.get("results", []))


async def run_adapter(rules: str, target: str) -> tuple[int, str]:
    from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter
    r = await SemgrepAdapter(config=rules).scan(target)
    return len(r), "✅"if r else "（无发现）"


def main() -> int:
    semgrep = find_semgrep()
    print("=" * 70)
    if not semgrep:
        print("❌ 未找到 semgrep —— 结论不可信（需要 semgrep 1.x）")
        print("   提示：本机 semgrep 可能装在系统 Python 而非项目 venv，")
        print("        见报告 §2.2「镜像型缺陷」。")
        return 1
    print(f"semgrep: {semgrep}")
    ver = subprocess.run([semgrep, "--version"], capture_output=True, text=True)
    print(f"版本   : {(ver.stdout or ver.stderr).strip().splitlines()[0][:60]}")

    # 探针目录放在 _runtime_cache 下 —— 本项目 .gitignore 第 2 行就是它
    base = ROOT / "_runtime_cache" / "_probe_sast"
    ignored_dir = base / "target"
    rules_file = base / "rules.yaml"
    if base.exists():
        shutil.rmtree(base)
    ignored_dir.mkdir(parents=True)
    rules_file.write_text(RULE, encoding="utf-8")
    (ignored_dir / "app.py").write_text(SAMPLE, encoding="utf-8")

    # 关键校验：探针目录必须真的被 gitignore，否则整个测试无意义
    chk = subprocess.run(
        ["git", "check-ignore", "-v", str(ignored_dir / "app.py")],
        cwd=ROOT, capture_output=True, text=True,
    )
    print(f"\n[前置校验] git check-ignore -> exit={chk.returncode}")
    if chk.returncode != 0:
        print("❌ 探针目录未被 gitignore ⇒ 本测试无效（会扫到文件、得 1 条）")
        shutil.rmtree(base, ignore_errors=True)
        return 1
    print(f"           {chk.stdout.strip()}")

    print("\n" + "-" * 70)
    print("实验：同一规则、同一目录，唯一变量 = --no-git-ignore")
    print("-" * 70)
    n_default = run_cli(semgrep, str(rules_file), str(ignored_dir), [])
    n_forced = run_cli(semgrep, str(rules_file), str(ignored_dir), ["--no-git-ignore"])
    print(f"CLI 默认              -> {n_default} 条")
    print(f"CLI 加 --no-git-ignore -> {n_forced} 条")

    n_adapter, mark = asyncio.run(run_adapter(str(rules_file), str(ignored_dir)))
    print(f"SemgrepAdapter        -> {n_adapter} 条 {mark}")

    # ── 防假阳性：适配器在**非 ignore 目录**上必须能检出 ──
    # 若这里也是 0，说明 0 条来自「SAST 被配置关闭 / 工具没输出」等**别的原因**，
    # 那么上面 "adapter=0" 就不能证明 gitignore 缺陷 ⇒ 探针无效。
    print("\n[对照] 同一适配器跑**未被 gitignore** 的目录：")
    plain = Path(tempfile.mkdtemp(prefix="sast_plain_"))
    try:
        (plain / "app.py").write_text(SAMPLE, encoding="utf-8")
        n_plain, _ = asyncio.run(run_adapter(str(rules_file), str(plain)))
        print(f"  SemgrepAdapter-> {n_plain} 条（必须 > 0，否则探针无效）")
    finally:
        shutil.rmtree(plain, ignore_errors=True)

    shutil.rmtree(base, ignore_errors=True)

    print("\n" + "=" * 70)
    # 判定必须同时满足：ignore 目录 0 条 / 强制后有结果 / 非 ignore 目录有结果
    reproduced = (n_default == 0 and n_forced > 0 and n_adapter == 0 and n_plain > 0)
    if reproduced:
        print("✅ 缺陷已复现：被 gitignore 的目标被扫成 0 条，且适配器打印 ✅")
        print("   ⇒ SAST 在 vendor/ node_modules/ CI 临时目录等常见路径下静默漏报。")
        print("   修法：semgrep_adapter.py 的 cmd 加 --no-git-ignore")
        return 0

    if n_plain == 0:
        print("❌ 对照组也 0 条 ⇒ 0 条来自 SAST 未启用/工具无输出，不是 gitignore 问题")
        print("   （常见原因：ENABLE_SAST=0、semgrep 不在 PATH、settings 在 import 期已锁定）")
        print("   ⇒ 本次结果不能证明任何东西，请修好环境后重跑。")
        return 1

    print(f"⚠️ 未复现（cli_default={n_default} cli_forced={n_forced} "
          f"adapter={n_adapter} plain={n_plain}）")
    print("   可能原因：semgrep 版本行为变化 / 目录已被 git 跟踪 / 环境不同")
    print("   ⇒ 结论不可信，请核对环境后再判。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())