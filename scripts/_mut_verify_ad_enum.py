"""`ad_enum` 引擎的变异验证。

为什么重写 Codex 初版（27 行）：
1. `TARGET.write_text(...)` —— Windows 上 text 模式把 `\\n` 翻成 `\\r\\n`，而目标
   文件本来就是 CRLF ⇒ `\\r\\r\\n`，**源码被写坏**（我在 RE 那份里踩过同一个坑）。
2. **没有基线前置检查** —— 守卫本来是红的时候，任何变异都会"被杀死"，那是假 KILL。
3. `INVALID`（锚点缺失）只 `continue`，不计数也不影响退出码 ⇒ 5 个变异里
   1 个锚点不存在（`if not url_in_scope(target, authorities):` 在重写后的引擎里
   已不存在）也能"成功"跑完。
4. 只有 5 个变异，且都不碰授权/配额/SMB 这三处**真实缺陷所在**的地方。

本版每个变异都对应 Codex 初版里**真实存在过**的一条缺陷，沿用
`_mut_verify_re_static.py`（9/9 KILLED）的三条硬约束。

⚠️ 只用**单行锚点**：目标文件是 CRLF，多行锚点里的 `\\n` 匹配不上 CRLF，
会整批退化成 "anchor missing"（假 INVALID）。
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).parents[1]
TARGET = ROOT / "src" / "vulnclaw" / "engines" / "ad_enum_engine.py"
GUARD = ROOT / "tests" / "test_ad_enum_guard.py"

_QUOTE_ANCHOR = 'quoted = quote(str(dn), safe="=, ")'

MUTATIONS: list[tuple[str, str, str]] = [
    # 1. 空主机名 fail-open（初版缺陷 3）：`url_in_scope` 对空 host 返回 True
    ("M1 empty-host guard removed", 'if not str(host or "").strip():', "if False:"),
    # 2. 上界闸门失效（初版缺陷 2 的一半）
    ("M2 ALLOWED_SCOPE ceiling disabled", "entries = parse_scope()", "entries = []"),
    # 3. 显式目标闸门失效 ⇒ 回环地址变成万能通行证（初版缺陷 2 的另一半）
    (
        "M3 explicit-authority gate disabled",
        "if not self._authority_allows(target, authorities):",
        "if False:",
    ),
    # 4. 没有 authorities 也放行
    ("M4 missing authorities accepted", "if not authorities:", "if False:"),
    # 5. 配额查询不再要那个属性 ⇒ 拿不到条目（初版缺陷 4：压根不发查询就报 "was queried"）
    (
        "M5 quota query drops the attribute",
        'attributes=["ms-DS-MachineAccountQuota"],',
        "attributes=[],",
    ),
    # 6. 没有配额值也上报 ⇒ 编造 finding（初版缺陷 4 的核心形态）
    ('M6 fabricates quota finding when value is absent', 'if value in (None, ""):', "if False:"),
    # 7. DN 不再做 URL 编码
    ("M7 DN url-encoding dropped", _QUOTE_ANCHOR, "quoted = str(dn)"),
    # 8. SMB 用 LDAP 的端口（初版缺陷 5 的一半）
    (
        "M8 SMB finding uses the LDAP port",
        'host, _SMB_PORT, host, "SMB-NULL-SESSION",',
        'host, _LDAP_PORT, host, "SMB-NULL-SESSION",',
    ),
    # 9. SMB 用 LDAP 的 scheme（初版缺陷 5 的另一半）
    (
        "M9 SMB finding falls back to ldap scheme",
        '"SMB null session accepted", scheme="smb",',
        '"SMB null session accepted",',
    ),
    # 10. 端口锁定失效 ⇒ 636 能被 :389 的授权命中
    (
        "M10 authority port pinning disabled",
        "if parsed.port is not None and auth_port is not None and parsed.port != auth_port:",
        "if False:",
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
    """结构化判定，不做关键字子串匹配（pytest 会回显源码与 docstring）。"""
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
