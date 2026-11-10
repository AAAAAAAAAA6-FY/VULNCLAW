#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""H.4 工具治理覆盖评估（只读工具目录，不重装/不扫描）。

清单 v2 组 H：评审关注「所有会出网/会写本地的工具都有熔断」——danger_guard 已按
DANGEROUS_OPS / DANGEROUS_TOOL_PARAMS 做参数级熔断。本脚本从治理权威声明
`core/data/tool_directory.yaml` 角度，评估「受管覆盖」与「风险分类」：
  - 受管工具总数 / 按 danger(safe/guarded/destructive) 分布；
  - 按 capability 分布；
  - 完整性校验开关（defaults.verify_on_use）；
  - 未钉定版本（缺 ver）的工具——供应链不可复现风险点；
  - 治理评分（受管率 + 版本钉定率 + 校验开关）。
用法：
    python scripts/tool_governance_audit.py
输出：
    控制台评估表 + 一行 GOVERNANCE 指标
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIR_YAML = ROOT / "src" / "vulnclaw" / "core" / "data" / "tool_directory.yaml"


_PROBE_TIMEOUT = 20
# 这些字样出现即说明"文件在但跑不起来"（缺 DLL / 架构不符 / 权限 / 解释器缺失）
# 2026-10-05：补**脚本/解释器型工具的缺依赖与崩溃**特征 —— 原表漏了 `No module named`
# 与 traceback，于是一个"能启动但必然失败"的脚本包装入口会被判成 EXECUTABLE，
# 让工具可用性出现**假阳性**（诊断报告 SCANNER_DIAGNOSIS_20261005.md 的 P0-1
# 提出的机制，经复核为真；但该报告建议的"改判 exit_code == 0"**不采纳**，
# 理由见 `_classify_probe` 的 docstring）。
_BAD_MARKERS = (
    "not a valid win32", "cannot execute", "no such file", "error while loading",
    "permission denied", "bad cpu type", "is not recognized",
    # --- 2026-10-05 补：缺依赖 / 解释器崩溃 ---
    "no module named", "modulenotfounderror", "importerror",
    "traceback (most recent call last)", "syntaxerror",
    "can't open file", "cannot find the file", "the system cannot find",
    "command not found",
    # --- 2026-11-11 补：真实子命令级崩溃特征（全小写！）---
    # semgrep 真实 scan 崩在 OCaml 证书存储、zap 锁失败会顶格出现在 stderr。
    # ⚠️ _classify_probe 里 m 原样比较、被搜文本已 .lower()
    #    ⇒ 大小写混合的 marker 永远命中不到，新 marker 必须全小写。
    "ca_certs_iter_on_anchors", "semgrep-core exited with",
    "failed to acquire home directory lock", "permissionerror",
    # --- 2026-10-26 补：中文 Windows 的系统报错（体检报告 P2 实测）---
    # 病灶：本表原本**只有英文**，而中文版 cmd.exe 输出的是
    #   'java' 不是内部或外部命令，也不是可运行的程序
    # ⇒ `_classify_probe` 落回 EXECUTABLE ⇒ 治理审计据此报告 zap "可执行"，
    #   而它连 java 都起不来（实测 zap-cli.bat 输出上述中文报错 + exit 1）。
    # 这是**假阳性**，比假阴性更糟：让人以为能力在位，实际一条都跑不出来。
    #
    # 编码已实测：`subprocess.run(text=True)` 用 locale 编码（本机 cp936）
    # 解码，中文错误串解出来是**正确字符**（实测 "不是内部或外部命令" in blob
    # 为 True，码点 0x4e0d/0x662f）。故字面量直接匹配即可，无需乱码兜底。
    "不是内部或外部命令",
    "也不是可运行的程序",
    "系统找不到指定的路径",
    "系统找不到指定的文件",
    "拒绝访问",
    "另一个程序正在使用此文件",
    "文件名、目录名或卷标语法不正确",
)


def _decode_probe_blob(raw):
    """探针输出解码：产出全部候选视图供判定逐视图判错。
    三层：utf-8 严格（Go 工具 banner）；GBK 严格（cmd/bat 错误输出，实测
    ysoserial.bat/zap 的「不是内部或外部命令」）；双 replace 兜底（bat 混合流
    两个编码严格解码都失败 ⇒ 必须留 replace 视图，否则真不可用会误判 EXECUTABLE）。
    判定时任一视图命中错误特征即判 UNEXECUTABLE（见 _classify_probe）。
    """
    if isinstance(raw, str):
        return [raw]
    views = []
    for enc in ("utf-8", "gbk"):
        try:
            views.append(raw.decode(enc).strip())
        except UnicodeDecodeError:
            continue
    views.append(raw.decode("utf-8", errors="replace").strip())
    views.append(raw.decode("gbk", errors="replace").strip())
    return views


def _classify_probe(blob: str) -> str:
    """按探针输出判定 `EXECUTABLE` / `UNEXECUTABLE`（抽成纯函数，便于守卫直测）。

    **刻意不看 rc**（沿用原设计，2026-10-05 复核后保留）：
    `-h` 在多数 CLI 上返回 1/2（用法提示），按 rc 判会把**大量能正常跑的工具**
    误判为不可用 —— 那比起假阳性更糟（会让人去"补"一个本来好好的工具）。
    真正要判的是：**有没有产出输出** + **是否命中失败特征串**。
    """
    views = _decode_probe_blob(blob)
    for text in views:
        text = (text or "").strip()
        if not text:
            continue
        low_full = text.lower()
        # 2026-11-09 修复：`-h` 的帮助文本（argparse usage）可能恰好包含错误特征子串
    # （实测：mitmdump -h 的 WireGuard 帮助行 "If no such file exists, it will be
    # created on startup" 命中 "no such file" ⇒ 可正常运行的工具被误判 UNEXECUTABLE）。
    # 判定口径：错误特征必须出现在**顶格行**（错误输出从不缩进；帮助文本正文全部
    # 缩进）。Traceback 例外天然成立——首行 "Traceback (most recent call last):"
    # 顶格即命中，无需看内部缩进行。若整段输出没有任何顶格行（罕见），回退全量匹配。
        low_top = "\n".join(
            ln for ln in text.splitlines() if ln[:1] not in (" ", "\t")
        ).lower()
        if low_top:
            if any(m in low_top for m in _BAD_MARKERS):
                return "UNEXECUTABLE"
        elif any(m in low_full for m in _BAD_MARKERS):
            return "UNEXECUTABLE"
    if all(not (v or "").strip() for v in views):
        return "UNEXECUTABLE"
    return "EXECUTABLE"


def _probe_tools(names):
    """健康探针：真跑一条最小命令（-h），验"可执行"而非仅"文件存在"。

    返回 [(tool, state, detail)]，state ∈ EXECUTABLE / UNEXECUTABLE / MISSING / ERROR。

    为什么需要它：`tool_available()` 只解析路径，**不保证跑得起来** —— 缺 DLL、
    架构不符、权限不足、脚本型工具缺解释器，都要到真正调用时才炸。
    历史教训（第 62-65 轮）：5 个工具二进制从未安装、代码却在跑 → 永久静默空转。

    判据刻意**不看 rc**：`-h` 在多数 CLI 上返回 1/2（用法提示），
    真正要判的是"有没有产出输出"以及"是否命中失败特征"。
    """
    import subprocess
    from vulnclaw.core.tool_registry import is_tool_denied, resolve_tool_path

    rows = []
    for name in names:
        # 2026-11-09：显式禁用（TOOL_DENYLIST）与未安装是两个状态，混报 MISSING 会
        # 误导排查（实测：.env TOOL_DENYLIST=semgrep ⇒ semgrep 是显式禁用项，
        # 不是缺失项；resolve_tool_path 对 denied 一律 None ⇒ 探针误报 MISSING）。
        try:
            if is_tool_denied(name):
                rows.append((name, "DENIED", "TOOL_DENYLIST")); continue  # noqa: E702 - 保持单行紧凑写法
        except Exception:  # noqa: BLE001 - 判定异常走原路径
            pass
        try:
            path = resolve_tool_path(name)
        except Exception as exc:  # noqa: BLE001
            rows.append((name, "ERROR", f"resolve 异常: {exc}")); continue  # noqa: E702 - 保持单行紧凑写法
        if not path:
            rows.append((name, "MISSING", "")); continue  # noqa: E702 - 保持单行紧凑写法
        cmd = [str(path), "-h"]
        if str(path).lower().endswith(".py"):
            cmd = [sys.executable, str(path), "-h"]  # 脚本型工具（如 sqlmap 的 .py）
        try:
            # 2026-11-09 修复：text=True 用 locale（本机 cp936）起 readerthread 解码，
            # Go 工具输出含 UTF-8/GBK 混合字节 ⇒ UnicodeDecodeError ⇒ stdout/stderr
            # 缓冲整体被丢弃 ⇒ blob 空 ⇒ 五个正常工具（EHole/cdncheck/fscan/httpx/rad）
            # 被误判 UNEXECUTABLE。改 bytes 模式自行解码，解码口径三层：
            # ① utf-8 严格解码（Go 工具 banner 是 UTF-8）；② GBK（Windows cmd/bat 的
            # 错误输出是 GBK 字节——实测 ysoserial.bat/zap 的 "不是内部或外部命令"，
            # utf-8 replace 解成 \ufffd ⇒ BAD_MARKERS 中文串匹配不上 ⇒ 真不可用的
            # 工具被误判 EXECUTABLE）；③ errors="replace" 兜底。
            r = subprocess.run(cmd, capture_output=True, timeout=_PROBE_TIMEOUT)
            _raw = (r.stdout or b"") + (r.stderr or b"")
            blob = _decode_probe_blob(_raw)[0]
            state = _classify_probe(_raw)
            if state == "UNEXECUTABLE":
                rows.append((name, "UNEXECUTABLE",
                             blob.splitlines()[0][:90] if blob else "无输出"))
            else:
                rows.append((name, "EXECUTABLE", blob.splitlines()[0][:90]))
        except Exception as exc:  # noqa: BLE001
            rows.append((name, "ERROR", f"{type(exc).__name__}: {exc}"[:90]))
    return rows


def main() -> int:
    if not DIR_YAML.exists():
        print(f"NO_TOOL_DIRECTORY {DIR_YAML}")
        return 0
    try:
        import yaml
    except Exception:  # noqa: BLE001
        print("PyYAML 未安装，无法解析工具目录")
        return 0

    data = yaml.safe_load(DIR_YAML.read_text(encoding="utf-8")) or {}
    tools: dict = data.get("tools", {}) or {}
    defaults: dict = data.get("defaults", {}) or {}
    total = len(tools)
    by_danger: dict[str, int] = {}
    by_cap: dict[str, int] = {}
    unpinned = 0
    for name, spec in tools.items():
        spec = spec or {}
        d = str(spec.get("danger", "unknown"))
        by_danger[d] = by_danger.get(d, 0) + 1
        c = str(spec.get("capability", "unknown"))
        by_cap[c] = by_cap.get(c, 0) + 1
        if not spec.get("ver"):
            unpinned += 1

    verify = bool(defaults.get("verify_on_use", False))
    health = defaults.get("health", {}) or {}
    print(f"TOOL_DIRECTORY tools={total} verify_on_use={verify}")
    print("| danger | count |")
    print("|---|---|")
    for k in ("safe", "guarded", "destructive", "unknown"):
        if by_danger.get(k):
            print(f"| {k} | {by_danger[k]} |")
    print("| capability | count |")
    print("|---|---|")
    for c, n in sorted(by_cap.items(), key=lambda x: -x[1]):
        print(f"| `{c}` | {n} |")
    print(f"UNPINNED_VERSION={unpinned} HEALTH_MAX_FAIL={health.get('max_consecutive_failures','-')} "
          f"HEALTH_TTL={health.get('degraded_ttl_seconds','-')}s")
    # 治理评分：受管率 100%（都在目录中）+ 版本钉定率 + 校验开关
    pin_rate = (total - unpinned) / total if total else 0
    score = round((1.0 * (1 if total else 0) + pin_rate + (1 if verify else 0)) / 3 * 100)
    gov = {"managed": total, "unpinned": unpinned, "pin_rate": round(pin_rate, 3),
           "verify_on_use": verify, "score": score}
    print(f"GOVERNANCE={json.dumps(gov, ensure_ascii=False)}")
    print(f"评分说明：受管率100% + 版本钉定率{pin_rate*100:.0f}% + 校验开关{1 if verify else 0} -> {score}/100")

    # ---- 外部工具健康探针（--probe）：验"可执行"，而不只是"文件存在" ----
    if "--probe" in sys.argv:
        try:
            _src = ROOT / "src"
            if str(_src) not in sys.path:
                sys.path.insert(0, str(_src))
            try:
                from vulnclaw.core.numpy_compat import install_numpy_compat_stub_if_needed
                install_numpy_compat_stub_if_needed()
            except Exception:  # noqa: BLE001
                pass
            print("| tool | probe | 首行输出 |")
            print("|---|---|---|")
            rows = _probe_tools(sorted(tools.keys()))
            for name, state, detail in rows:
                # 2026-11-09：stdout 编码（本机 cp936）解不出 replace 字符（工具 banner
                # 经 utf-8 replace 解码产生 \ufffd）⇒ print 崩 ⇒ 整个探针结果块丢失。
                # 输出行按 stdout 编码做 errors="replace" 降级，探针结果永不为零。
                safe = lambda s: str(s).encode(sys.stdout.encoding or "utf-8", errors="replace").decode(sys.stdout.encoding or "utf-8")
                print(f"| `{safe(name)}` | {safe(state)} | {safe(detail)} |")
            bad = [r for r in rows if r[1] in ("UNEXECUTABLE", "ERROR")]
            print(f"PROBE_UNEXECUTABLE={len(bad)} {[r[0] for r in bad]}")
        except Exception as exc:  # noqa: BLE001
            print(f"PROBE_UNAVAILABLE {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
