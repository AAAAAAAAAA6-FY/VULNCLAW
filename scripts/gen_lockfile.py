"""生成 `_runtime_cache/requirements-lock.txt`（本机依赖快照）。

## 为什么有这个脚本

`pyproject.toml` 的 `[project.optional-dependencies]` 注释原本写着：

> T04 依赖可复现（2026-09-15）：dev 工具链锁下限，配合
> `_runtime_cache/requirements-lock.txt`（pip freeze 产物，运行时缓存不入库）
> 保证 CI/本地环境可复现。

体检报告 P3 指出这是**承诺落空**：`_runtime_cache/` 被 `.gitignore:2` 忽略
⇒ 该文件在干净 clone 里**永远不存在** ⇒ 「配合它保证可复现」在物理上不可能成立。
而且全仓**没有任何生成器**（grep `pip freeze` 零命中），连本地都造不出来。

## 本脚本的定位（如实）

它**不**提供跨机器可复现性 —— 一个 gitignored 的文件做不到这件事。它提供的是：

1. **本地环境快照**：排障时能回答「当时装的是哪一版」；
2. **漂移检测**：与上次快照对比，能看出某次失败是不是依赖被动过；
3. **可重跑**：随时重新生成，不需要记 `pip freeze` 的参数。

跨机器可复现性由 `pyproject.toml` 的**下限约束** + CI 的 `pip install` 保证，
不由本文件保证 —— 这个区分写进 pyproject 注释与守卫
`tests/test_lockfile_promise_is_honest.py`。

## 用法

    venv/Scripts/python.exe -P scripts/gen_lockfile.py            # 生成
    venv/Scripts/python.exe -P scripts/gen_lockfile.py --check     # 只比对，不写

`--check` 在文件缺失或与当前环境不一致时 exit 1，可用于本地自查。
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_OUT = _ROOT / "_runtime_cache" / "requirements-lock.txt"

_HEADER = """\
# 本机依赖快照 —— 由 scripts/gen_lockfile.py 生成，**请勿手改**
#
# ⚠️ 本文件在 `_runtime_cache/`（.gitignore:2）内 ⇒ **不入库**、干净 clone 里不存在。
#    它只用于「本地排障 + 漂移检测」，**不构成**跨机器可复现性保证。
#    跨机器可复现性由 pyproject.toml 的下限约束 + CI 的 pip install 保证。
#
# 重新生成：venv/Scripts/python.exe -P scripts/gen_lockfile.py
"""


def _freeze() -> str:
    """当前解释器的 `pip freeze`（失败时返回空串并说明）。"""
    try:
        out = subprocess.run(
            [sys.executable, "-m", "pip", "freeze", "--all"],
            capture_output=True, text=True, timeout=180,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[gen_lockfile] pip freeze 执行失败: {exc}", file=sys.stderr)
        return ""
    if out.returncode != 0:
        print(f"[gen_lockfile] pip freeze 返回 {out.returncode}: "
              f"{(out.stderr or '')[:200]}", file=sys.stderr)
        return ""
    # 去掉本项目的可编辑安装行（`-e ...` / `pentest-platform @ file://...`），
    # 它们随工作目录变化，进快照只会制造假漂移。
    keep = []
    for line in (out.stdout or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("-e ") or " @ file://" in s:
            continue
        keep.append(s)
    return "\n".join(sorted(keep, key=str.lower)) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="生成 _runtime_cache/requirements-lock.txt")
    ap.add_argument("--check", action="store_true",
                    help="只比对不写；缺失或不一致时 exit 1")
    args = ap.parse_args(argv)

    body = _freeze()
    if not body:
        print("[gen_lockfile] 拿不到依赖快照，未写文件", file=sys.stderr)
        return 2
    content = _HEADER + "\n" + body

    if args.check:
        if not _OUT.exists():
            print(f"[gen_lockfile] 缺失: {_OUT.relative_to(_ROOT)}（先跑一次不带 --check 的）",
                  file=sys.stderr)
            return 1
        old = _OUT.read_text(encoding="utf-8")
        old_body = "\n".join(
            ln for ln in old.splitlines() if ln.strip() and not ln.startswith("#")
        ) + "\n"
        if old_body.strip() != body.strip():
            print("[gen_lockfile] 与当前环境不一致（依赖被改动过？）", file=sys.stderr)
            return 1
        print("[gen_lockfile] OK: 快照与当前环境一致")
        return 0

    _OUT.parent.mkdir(parents=True, exist_ok=True)
    _OUT.write_text(content, encoding="utf-8")
    n = len([ln for ln in body.splitlines() if ln.strip()])
    print(f"[gen_lockfile] 已写 {_OUT.relative_to(_ROOT)}（{n} 个包）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
