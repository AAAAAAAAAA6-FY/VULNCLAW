# -*- coding: utf-8 -*-
"""验收凭证工具：跑回归 → 落 junitxml → 生成**可入库**的凭证摘要（含 sha256）。

## 为什么需要它（P-a/P-b 的落地）

2026-10-07 定案的事故：`_runtime_cache` 根目录的散落文件（含 `regression_*.xml`）
在冷却 `RUNTIME_JUNK_MAX_AGE_H`（默认 2h）后被 `core/utils.py` 的过程文件归档
收进 `_runtime_cache/misc_archive.zip` 并**删除源文件**（`_zip_into` 是"先写后删"）。
而 `misc_archive.zip` 本身在 `.gitignore` 里（`_runtime_cache/`）⇒
**验收凭证事后不可复核**。

实证：`_runtime_cache/misc_archive.zip` 内实测含4 个被收走的 junitxml ——
`regression_20261007.xml` / `regression_final_20261007.xml` /
`regression_confirm_20261007.xml` / `regression_wb_20261007.xml`。
裸搜磁盘搜不到，是因为它们在 zip 里，不是"从没存在过"。

本工具的分工：
  * junitxml **原件**仍写 `_runtime_cache/verify/`（大文件，不入 git）
    ⚠️ 注意：写在**子目录**才安全——归档只扫 `_runtime_cache` **根目录**的散落文件，
      子目录不在扫描范围内。写根目录则 2h 后必被 zip 走。
  * **摘要**（tests/failures/errors/skipped + 各失败项 + 三个 sha256）
    写 `docs/reports/REGRESSION_CREDENTIAL_<stamp>.md`，**入 git**，永久可复核

用法：
    python scripts/regression_credential.py --out _runtime_cache/verify/r1.xml
    python scripts/regression_credential.py --out ... --label "T4-1 修复后"
    python scripts/regression_credential.py --from-existing <xml> --label "复核既有 xml"

退出码：0=全绿；1=有失败/错误；2=用法错误或文件不存在。
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[1]
CRED_DIR = ROOT / "docs" / "reports"


def sha256_of(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_junit(path: pathlib.Path):
    root = ET.parse(path).getroot()
    suites = root.findall("testsuite") or [root]
    tot = fails = errs = skips = 0
    failing = []
    for s in suites:
        tot += int(s.get("tests", 0))
        fails += int(s.get("failures", 0))
        errs += int(s.get("errors", 0))
        skips += int(s.get("skipped", 0))
        for tc in s.findall("testcase"):
            if tc.find("failure") is not None or tc.find("error") is not None:
                failing.append(f"{tc.get('classname', '?')}::{tc.get('name')}")
    return tot, fails, errs, skips, failing


def git_rev() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                              cwd=str(ROOT), capture_output=True, text=True).stdout.strip() or "?"
    except Exception:  # noqa: BLE001 - [probe] 取不到凭据返回 '?'（未知）
        return "?"


def git_dirty() -> str:
    try:
        out = subprocess.run(["git", "status", "--porcelain", "src/", "tests/", "scripts/"],
                             cwd=str(ROOT), capture_output=True, text=True).stdout.strip()
        return "有未提交改动(src/tests/scripts)" if out else "干净"
    except Exception:  # noqa: BLE001 - [probe] 取不到凭据返回 '?'（未知）
        return "?"


def build_credential(xml: pathlib.Path, label: str, cmd: str) -> pathlib.Path:
    tot, fails, errs, skips, failing = parse_junit(xml)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    rev = git_rev()
    digest = sha256_of(xml)
    size = xml.stat().st_size
    verdict = "✅ 全绿" if (fails == 0 and errs == 0) else f"❌ {fails}F+{errs}E"

    lines = [
        f"# 回归验收凭证 {stamp}",
        "",
        f"- **结论**：{verdict}",
        f"- **标签**：{label}",
        f"- **提交**：`{rev}`（{git_dirty()}）",
        f"- **时间**：{datetime.datetime.now():%Y-%m-%d %H:%M:%S}",
        "",
        "## 计数",
        "",
        "| 项 | 值 |",
        "|---|---|",
        f"| tests | {tot} |",
        f"| failures | {fails} |",
        f"| errors | {errs} |",
        f"| skipped | {skips} |",
        "",
        "## 凭证（可事后复核）",
        "",
        f"- **junitxml 原件**：`{xml.relative_to(ROOT) if xml.is_absolute() and ROOT in xml.parents else xml}`"
        f"（{size:,} 字节，**不入 git**，位于 `_runtime_cache` **子目录**——"
        f"归档只扫根目录散落文件，子目录不在范围内）",
        f"- **sha256**：`{digest}`",
        "",
        "复核方式：",
        "",
        "```bash",
        f"sha256sum {xml.name}   # 应等于上面的 sha256",
        "```",
        "",
        "- **生成命令**：",
        "",
        "```bash",
        cmd,
        "```",
        "",
    ]

    if failing:
        lines += ["## 失败项清单", ""]
        lines += [f"{i}. `{n}`" for i, n in enumerate(failing, 1)]
        lines += ["", "> 逐条判定：单独跑是否绿（绿 ⇒ 测试间污染）／是否与本次改动相关。", ""]
    else:
        lines += ["## 失败项清单", "", "无。", ""]

    lines += [
        "---",
        "",
        "## ⚠️ 为什么要有这份文件",
        "",
        "2026-10-07 事故：`_runtime_cache` **根目录**的散落文件（含 `regression_*.xml`）",
        "在冷却 `RUNTIME_JUNK_MAX_AGE_H`（默认 2h）后被 `core/utils.py` 的过程文件归档",
        "收进 `_runtime_cache/misc_archive.zip` 并**删除源文件**；该 zip 在 `.gitignore` 内",
        "⇒ 任何「零失败」声明事后都无法复核。",
        "",
        "实证：`_runtime_cache/misc_archive.zip` 内实测含 4 个被收走的 junitxml",
        "（`regression_20261007.xml` / `regression_final_20261007.xml` /",
        "`regression_confirm_20261007.xml` / `regression_wb_20261007.xml`）。",
        "",
        "**约定**：验收凭证摘要入 git（本文档即），junitxml 原件只写 `_runtime_cache` 的**子目录**。",
        "",
    ]

    CRED_DIR.mkdir(parents=True, exist_ok=True)
    out = CRED_DIR / f"REGRESSION_CREDENTIAL_{stamp}.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="跑回归并生成可入库的验收凭证")
    ap.add_argument("--out", help="junitxml 输出路径（建议放 _runtime_cache 的子目录）")
    ap.add_argument("--from-existing", help="不跑测试，直接对既有 xml 生成凭证")
    ap.add_argument("--label", default="", help="本次验收的标签")
    ap.add_argument("--tests", default="tests/", help="测试目录（默认 tests/）")
    args = ap.parse_args()

    if args.from_existing:
        xml = pathlib.Path(args.from_existing)
        if not xml.is_absolute():
            xml = ROOT / xml
        if not xml.exists():
            print(f"❌ 文件不存在：{xml}")
            return 2
        cmd = f"python scripts/regression_credential.py --from-existing {args.from_existing}"
    else:
        xml = pathlib.Path(args.out) if args.out else \
            ROOT / "_runtime_cache" / "verify" / f"regression_{datetime.datetime.now():%Y%m%d_%H%M%S}.xml"
        if not xml.is_absolute():
            xml = ROOT / xml
        # 关键：**子目录**才不被过程文件归档扫走
        xml.parent.mkdir(parents=True, exist_ok=True)
        cmd = f"python scripts/regression_credential.py --out {xml.relative_to(ROOT)}"
        print(f"▶ 跑回归，junitxml → {xml.relative_to(ROOT)}")
        print("  （全量约 25 分钟；期间请勿改动工作区文件——全仓扫描型守卫会读到脏数据）\n")
        rc = subprocess.run(
            [sys.executable, "-m", "pytest", args.tests, "-q", "--no-header",
             "-p", "no:cacheprovider", f"--junitxml={xml}"],
            cwd=str(ROOT),
        )
        if not xml.exists():
            print(f"❌ 未生成 junitxml：{xml}（pytest rc={rc.returncode}）")
            return 2

    cred = build_credential(xml, args.label or "(未标注)", cmd)
    tot, fails, errs, skips, failing = parse_junit(xml)

    print()
    print("=" * 68)
    print(f"tests={tot}  failures={fails}  errors={errs}  skipped={skips}")
    print(f"sha256(xml) = {sha256_of(xml)}")
    print(f"凭证已写入：{cred.relative_to(ROOT)}")
    print("=" * 68)
    for n in failing:
        print(f"  FAILED {n}")

    return 0 if (fails == 0 and errs == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
