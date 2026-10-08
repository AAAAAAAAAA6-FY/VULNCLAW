"""`mobile_static` 引擎的变异验证。

为什么重写 Codex 初版（44 行）：
1. 它用 `TARGET.write_text(...)` —— Windows 上 text 模式把 `\\n` 翻成 `\\r\\n`，
   而目标文件本来就是 CRLF，结果是 `\\r\\r\\n`，**源码被写坏**（我在
   `_mut_verify_re_static.py` 里踩过同一个坑）。必须 `write_bytes`。
2. 它**没有基线前置检查** —— 守卫本来是红的时候，任何变异都会"被杀死"，
   那是假 KILL，不是证明。
3. `INVALID`（锚点缺失）只 `continue`，既不计数也不影响退出码 ⇒ 5 个变异里
   4 个锚点不存在也能"成功"退出。
4. 它有一条变异是去改**守卫文件**（`assert len(kept) == 2` → `== 1`）——
   把测试改坏以证明测试会红是同义反复，证明不了被测代码的任何事情。

本版沿用 `_mut_verify_re_static.py`（9/9 KILLED）的三条硬约束：
前置条件基线必须绿；INVALID 与 KILLED 结构化分开；还原必须逐字节 sha256 自证。
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).parents[1]
TARGET = ROOT / "src" / "vulnclaw" / "engines" / "mobile_static_engine.py"
GUARD = ROOT / "tests" / "test_mobile_static_guard.py"

MUTATIONS: list[tuple[str, str, str]] = [
    # 1. 接线：样本型引擎必须留在覆盖率兜底池之外，否则每轮扫描都会拿 URL 调它
    ("M1 requires_artifact flipped off", "requires_artifact = True", "requires_artifact = False"),
    # 2. 命名空间常量坏掉 ⇒ lxml 里读不到任何 android: 属性（真库返回 Element 的关键）
    (
        "M2 android namespace constant broken",
        'ANDROID_NS = "{http://schemas.android.com/apk/res/android}"',
        'ANDROID_NS = "{urn:not-android}"',
    ),
    # 3. 布尔真值集合失配 ⇒ 开关型设置全部漏报
    ("M3 truthy set mismatched", '_TRUTHY = ("true", "1")', '_TRUTHY = ("flag-on",)'),
    # 4. 隐式导出分支断掉（Android 12 之前带 intent-filter 未声明 exported 同样可达）
    ("M4 implicit-export branch disabled", "elif not explicit and has_filter:", "elif False:"),
    # 5. 危险权限不再标 Medium ⇒ 风险分级失真
    (
        "M5 dangerous-permission severity flattened",
        '"Medium" if short in _DANGEROUS_PERMISSIONS else "Info",',
        '"Info",',
    ),
    # 6. 样本身份退化成不含 digest ⇒ 去重键失真
    (
        "M6 identity loses sample digest",
        'artifact_url = f"artifact://sha256/{digest}/{path.name}"',
        'artifact_url = f"artifact://{path.name}"',
    ),
    # 7. scan 不再是协程
    ("M7 scan is no longer async", "async def scan(", "def scan("),
    # 8. 拿掉"清单不存在"的可见信号
    (
        "M8 manifest-absent warning removed",
        'logger.warning("mobile_static: AndroidManifest.xml not present in the artifact")',
        "pass",
    ),
    # 9. 拿掉"清单结构解析失败"的可见信号（静默降级的入口）
    (
        "M9 manifest-structure-failure warning removed",
        'logger.warning("mobile_static: manifest structure parsing failed: %s", exc)',
        "pass",
    ),
    # 10. 清单根本拿不到 ⇒ 核心能力整体消失（守卫必须抓到）
    (
        "M10 manifest retrieval short-circuited",
        "manifest = apk.get_android_manifest_xml()",
        "manifest = None",
    ),
]


def _run_guard() -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "pytest", str(GUARD), "-q", "--no-header", "-p", "no:randomly"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )


def _classify(proc: subprocess.CompletedProcess, mutated_source: str) -> str:
    """结构化判定，不做关键字子串匹配。

    pytest 的失败输出会回显被测源码与 docstring —— 子串匹配会把真 KILL
    误判成 INVALID（我在 RE 那份脚本里就这么错过一次）。
    ① `compile()` 判语法；② pytest 汇总行最后一个词：含 "error" 才是结构无效。
    """
    try:
        compile(mutated_source, str(TARGET), "exec")
    except SyntaxError:
        return "INVALID"
    if proc.returncode == 0:
        return "SURVIVED"
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    summary = lines[-1].lower() if lines else ""
    return "INVALID" if "error" in summary else "KILLED"


def _first_failure(proc: subprocess.CompletedProcess) -> str:
    for line in (proc.stdout or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("FAILED") or stripped.startswith("E "):
            return stripped[:200]
    return "(no failure line)"


def main() -> int:
    original = TARGET.read_bytes()
    baseline_hash = hashlib.sha256(original).hexdigest()

    print("=== precondition: guard baseline must be GREEN ===")
    base = _run_guard()
    if base.returncode != 0:
        print("BASELINE IS RED -- mutations would be meaningless. Aborting.")
        print((base.stdout or "")[-2000:])
        return 3
    print(f"baseline green; target sha256={baseline_hash[:16]}...")

    verdicts: dict[str, str] = {}
    for name, old, new in MUTATIONS:
        text = original.decode("utf-8")
        if old not in text:
            verdicts[name] = "INVALID"
            print(f"{name}: INVALID (anchor missing)")
            continue
        mutated_source = text.replace(old, new, 1)
        # write_bytes 而非 write_text：见模块 docstring 第 1 条
        TARGET.write_bytes(mutated_source.encode("utf-8"))
        try:
            proc = _run_guard()
            verdict = _classify(proc, mutated_source)
            detail = _first_failure(proc)
        finally:
            TARGET.write_bytes(original)
        restored = hashlib.sha256(TARGET.read_bytes()).hexdigest() == baseline_hash
        verdicts[name] = verdict
        print(f"{name}: {verdict}; restored={restored}; {detail}")
        if not restored:
            print("FATAL: target was NOT restored byte-for-byte. Aborting.")
            return 4

    killed = sum(1 for v in verdicts.values() if v == "KILLED")
    survived = [k for k, v in verdicts.items() if v == "SURVIVED"]
    invalid = [k for k, v in verdicts.items() if v == "INVALID"]
    print()
    print(f"KILLED={killed}/{len(MUTATIONS)}  SURVIVED={survived}  INVALID={invalid}")
    print(f"restored byte-for-byte: {hashlib.sha256(TARGET.read_bytes()).hexdigest() == baseline_hash}")
    return 0 if not survived and not invalid else 1


if __name__ == "__main__":
    sys.exit(main())
