# -*- coding: utf-8 -*-
"""P2-6 守卫补充：未接线能力清单**必须与显式白名单逐字一致**（2026-10-25）。

## 为什么单独一个文件（不并进 test_capability_chains_dispatchable.py）

同仓的另一个守卫文件（TRAE 维护）刻意**只断言不变量**，不钉具体清单 ——
它的理由成立：别的测试模块会临时注册探针 handler（如
tests/test_tool_wiring_regressions.py:1758 注册 port_scan/__guard_probe__ 且**不注销**），
导致**全局注册表状态随执行顺序漂移** ⇒ 硬编码清单断言会变成「顺序依赖的红」。

本文件用**另一个手段**拿到同一份确定性事实：
在**纯净子进程**里 import（不加载任何测试模块、不注册任何探针）
⇒ 注册表只含**生产代码真实登记**的 handler ⇒ 清单确定。

于是既保住了「清单可钉死」的价值（这是本任务要求的「显式白名单」），
又保住了「顺序无关」的稳健性。

## 白名单口径

「未接线」= 治目里有候选，但派发层注册表里**没有**该能力的处理函数。
每条都必须写清**为什么现在不接线**（不是「以后再说」）。
往白名单加一条 = 公开承认「这条能力链是 YAML 里的死数据」，必须���据。

## 双向断言（两个方向都红）

  · 实际未接线但白名单没登记 ⇒ 死数据没人认领；
  · 白名单登记了但实际已接线 ⇒ 白名单在洗白状态（守卫假绿）。
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

_ROOT = pathlib.Path(__file__).resolve().parents[1]


# ============================================================
# 显式白名单：当前**未接线**（治目有候选、注册表无处理函数）的能力
# ============================================================
_UNWIRED_WHITELIST: dict = {
    # --- 候选本机跑不出可解析结果（不是「还没做」）---
    "subdomain_enum": (
        "候选 subfinder/amass。amass 在治目里已实测「本机跑不出可解析结果」"
        "（%APPDATA%\amass 不可写，重定向后仍 90s 超时、-o 文件 0 主机名）"
        "⇒ 接线会制造「执行成功但解析为空」的假阴性（治目 amass 条目 + "
        "派发层 docstring 红线 3）。subfinder 侧有真实调用点"
        "（modules/recon.py::run_subfinder_async）但走硬编码分支、不是能力链。"
        "接线前提：先在本机拿到 amass 的真实输出样本。"
    ),
    "endpoint_discovery": (
        "候选 gau/katana/rad。三者在 modules/recon.py 里真被调用"
        "（_fetch_one_historical / EndpointCollector._rad_crawl），但都是硬编码分支，"
        "没走能力链。未接线理由：三者产出类型**不同**（历史 URL / HTML 爬取 / "
        "浏览器爬取），不是相互替代品，做成一条降级链本身语义可疑；且"
        "EndpointCollector 的调用时序（多源并发 + 各源预算）塞不进"
        "「首个真值胜出」的派发语义。"
    ),
    "fingerprint": (
        "候选 EHole。EHole 在 modules/recon.py::run_ehole_finger_async 真被调用，"
        "但同样是硬编码分支（写临时清单 + 读 JSON 输出文件）。未接线理由："
        "EHole 的输出**不落 stdout**（必须给 -o <file> 再读文件），"
        "与派发层「handler(**kwargs) -> 真值」契约不匹配；要接线得先把产物"
        "改造成 JSON 流，改动面超出「最小缺口」。"
    ),
    # --- 候选的接线在**别的层**且形态不同 ---
    "host_forensics": (
        "候选 wevtutil。由 modules/forensics/host_collector.py 经 run_tool 直调，"
        "且带**只读参数白名单**（guard_readonly_args 拒绝变更类子命令）——"
        "那是主机取证的专用安全闸，不适合下沉到通用派发层。未接线理由："
        "wevtutil 是**单件系统设施**（无替代品），不是可降级的一族。"
    ),
    "web_probe": (
        "候选 curl/nikto。nikto 由 modules/vuln_scanner/cve_nuclei.py::run_nikto "
        "经 run_tool 直调；curl 只在 ai/tools.py 的 AI spec 表里（文本用）。"
        "未接线理由：curl 在本平台的定位是「AI 层原始请求工具」，不是探测执行者；"
        "接进能力链会与 AI 层语义冲突，且 curl 无结构化探测输出。"
    ),
    "param_discovery": (
        "候选 arjun。由 modules/vuln_scanner/cve_nuclei.py 经 run_tool 直调"
        "（有 JSON 输出解析器 _parse_arjun_params）。未接线理由：与 fingerprint "
        "同型 —— 有真实调用点但走硬编码分支；接线要先决定「谁拥有这条链的"
        "调用时机」（CVE 流程 vs 通用侦察流程），属需单独设计的接线。"
    ),
    "secret_scan": (
        "候选 gitleaks/trivy/trufflehog。gitleaks 由 modules/collectors.py 经 "
        "run_tool 直调（JS 收集器里的密钥第二意见）；trivy 由 code/engines/"
        "trivy_adapter.py **直连 subprocess**（不经 run_tool）；trufflehog 本机未安装"
        "（治目已声明为有意的占位）。未接线理由：三者**执行位置与形态完全不同**，"
        "并成一条「首个真值胜出」的链会掩盖三者各自的语义边界。"
    ),
    "sast": (
        "候选 trivy/slither/semgrep/codeql。**四个候选全部由 code/engines/ 下的"
        "适配器直调 CLI**（不经 run_tool —— 治目 sast 段注释明写），其中 "
        "semgrep/codeql 本机无二进制。未接线理由：SAST 的执行面在 code 审计"
        "子系统（含 AST 符号索引、调用图 enrich），与 modules/recon 的能力链"
        "不是同一条流程；接线属跨子系统改造。"
    ),
    "sqli_deep": (
        "候选 sqlmap。由 deepsec/sqlmap_wrapper.py 与 ai/v100/phases/"
        "phases_executor.py 使用，**直连 subprocess**（不经 run_tool），且带危险参数黑名单。"
        "未接线理由：sqlmap 是 guarded 级利用工具，通用派发层没有承载"
        "「危险参数黑名单 + 深度利用会话」的位置；接线需先补派发层的危险级语义。"
    ),
    "oob": (
        "候选 interactsh-client。由 core/oob_channel.py 经 resolve_tool_path + "
        "run_tool 驱动，自带 **DNSLog 兜底通道**（治目 builtin_fallback）。"
        "未接线理由：OOB 通道是**长轮询会话**（域名申请 + 回调轮询），"
        "与「跑一次工具拿一份输出」的派发语义不同构。"
    ),
    # --- 候选会产生副作用 / 吃预算（本次刻意不选）---
    "template_scan": (
        "候选 nuclei。**副作用/预算档**：跑模板扫描要拉模板库、吃大量请求预算，"
        "且 nuclei 在本平台的真实入口是 ai/v100/phases/phases_executor.py 的 "
        "CVE 专项扫描（按 CVE 索引定向跑模板 id，不是全量模板扫描）。未接线理由："
        "把「定向 CVE 专项扫描」和「全量模板扫描」并成一条链会改变现有触发语义。"
    ),
    "dir_brute": (
        "候选 ffuf/feroxbuster。**副作用/预算档**：目录爆破会产生大量 HTTP 请求"
        "（guarded 危险级），治目 ffuf 条目的 limitations 明写「泛命中站点会产生"
        "大量 200 噪声」。ffuf 由 modules/vuln_scanner/directory_ffuf.py 经 run_tool 直调。"
        "未接线理由：dir_brute 是**有副作用的高预算**能力，接线必须先想清楚"
        "「谁给它字典、谁给它并发上限、谁给它去重」—— 不是最小缺口能承载的。"
    ),
    "xss_deep": (
        "候选 dalfox。dalfox 在本平台的执行面是 ai/tools.py 的 AI 可调用工具"
        "（CLITool.execute -> run_tool）+ core/tool_registry._TOOL_FALLBACKS 的"
        "「本地 XSS 引擎」兜底。未接线理由：XSS 深度扫描带**载荷投递**"
        "（payload 验证），与「只读探测」不同性质；且真接入需要确定"
        "「谁负责把回显判成漏洞」，那是引擎层的活。"
    ),
}


#: 已接线能力（注册表里真有处理函数）—— 与白名单互补。
_WIRED_EXPECTED = ("liveness", "port_scan")


def _pristine_wiring() -> dict:
    """在**纯净子进程**里取接线状态（不加载任何测试模块、不注册任何探针）。

    为什么必须开子进程：本仓别的测试模块会临时注册探针 handler 且不注销
    （tests/test_tool_wiring_regressions.py:1758 注册 port_scan/__guard_probe__），
    使**全局注册表随执行顺序漂移** ⇒ 同进程内断言清单必然顺序依赖。
    纯净子进程里注册表只含**生产代码真实登记**的 handler ⇒ 清单确定。

    ⚠️ 子进程里必须 import modules.recon —— 它才是**登记处理函数的那一侧**
    （register_handler 的真实调用点）。不 import 它，注册表恒空。
    """
    code = (
        "import vulnclaw.modules.recon\n"
        "from vulnclaw.core import capability_dispatch as cd\n"
        "print(cd.unwired_capabilities())\n"
        "print(cd.wired_capabilities())\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([
        str(_ROOT / "src"), env.get("PYTHONPATH", ""),
    ]).strip(os.pathsep)
    # ⚠️ 显式指定 encoding="utf-8" + errors="replace"：本机默认编码是 GBK，
    # 而子进程 stdout 里混着 logger 的中文告警（chromadb 初始化失败等）
    # ⇒ text=True 走 locale 解码会抛 UnicodeDecodeError（实测 pytest 报
    # PytestUnhandledThreadExceptionWarning，且 stdout 可能为空 ⇒ 断言假红）。
    # 换成 bytes 模式 + 显式 utf-8 解码，彻底绕开 locale 依赖。
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, cwd=str(_ROOT), env=env, timeout=180,
    )
    stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
    stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
    assert proc.returncode == 0, (
        f"纯净子进程读取接线状态失败 (rc={proc.returncode}):\n{stderr[-800:]}")
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    assert len(lines) >= 2, f"纯净子进程输出异常: {stdout!r}"
    import ast

    # lines 来自 bytes 解码后的 stdout（已显式 utf-8 + errors="replace"），
    # 但 literal_eval 仍可能遇到非 ASCII 前后缀 ⇒ 逐行再解一次。
    def _lit(s):
        try:
            return ast.literal_eval(s)
        except (ValueError, SyntaxError):
            return ast.literal_eval(s.encode("utf-8").decode("unicode_escape"))

    unwired = _lit(lines[0])
    wired = _lit(lines[1])
    return {"unwired": list(unwired), "wired": list(wired)}


def test_unwired_list_matches_explicit_whitelist():
    """未接线能力清单必须与**显式白名单逐字一致**（双向断言）。

    · 白名单里多一条（实际已接线却还留着）⇒ 白名单在洗白状态 ⇒ 假绿；
    · 白名单里少一条（实际未接线却没登记）⇒ 死数据没人认领 ⇒ 假绿。
    """
    got = _pristine_wiring()
    unwired = set(got["unwired"])
    allowed = set(_UNWIRED_WHITELIST)

    assert unwired == allowed, (
        "未接线能力清单与显式白名单不一致：\n"
        f"  实际未接线但白名单没登记: {sorted(unwired - allowed)}\n"
        f"  白名单登记了但实际已接线: {sorted(allowed - unwired)}\n"
        "  ⇒ 前者必须补理由（否则是没人知道的死数据），后者必须从白名单删除"
        "（否则白名单会洗白状态）。")


def test_wired_capabilities_match_expectation():
    """已接线能力必须是 liveness + port_scan（本次修复的实际成果）。

    这条钉住「最小缺口确实被接上了」—— 若有人把 register_handler 调用删掉，
    这条立刻红（而不是等到运行时才发现能力链排空）。
    """
    got = _pristine_wiring()
    assert tuple(sorted(got["wired"])) == tuple(sorted(_WIRED_EXPECTED)), (
        f"已接线能力与预期不符: 实际 {got['wired']}，预期 {list(_WIRED_EXPECTED)}")


def test_red_reference_unwired_count_is_positive():
    """**RED 对照**：未接线能力数必须 > 0（且不超过白名单数）。

    为什么这条不能省：若治理层坏掉、declared_capabilities() 返回空，
    上面的清单断言会**假绿**（「没有未接线能力」= 完美）。这条钉住"
    「确实存在未接线能力」，让整组守卫保持**有信息量**。
    """
    got = _pristine_wiring()
    assert len(got["unwired"]) > 0, (
        "未接线能力数为 0 —— 不可能（治目 16 条能力链，本项目只有 2 条接线）。"
        "若这条红了，多半是治理层/注册表读空了。")
    assert len(got["unwired"]) <= len(_UNWIRED_WHITELIST), (
        f"未接线能力数（{len(got['unwired'])}）超过白名单数"
        f"（{len(_UNWIRED_WHITELIST)}）⇒ 白名单整体失配（能力名写错？）")


def test_whitelist_entries_all_have_reasons():
    """白名单每一条都必须写明理由（不得留空/占位）。

    空理由 = 「以后再说」= 把死数据洗成「可解释的」—— 那正是治目注释里
    反复警告的「塞白名单等于把漏声明洗成可解释」。
    """
    for cap, reason in _UNWIRED_WHITELIST.items():
        assert isinstance(reason, str) and len(reason.strip()) >= 20, (
            f"白名单条目 {cap!r} 的理由缺失或过短"
            f"（{len(str(reason).strip())} 字）⇒ 必须写清「为什么现在不接线」")


def test_intentionally_empty_capabilities_are_still_empty():
    """`candidates: []` 的能力必须**仍然**是空的（不许悄悄塞进候选）。

    cross_check 的空链是刻意留空（commix 结构性不可得）。若哪天有人给它塞了
    候选，这条就红 —— 那时必须同时接线 + 更新白名单。
    """
    from vulnclaw.core import capability_dispatch as cd

    declared = cd.declared_capabilities()
    assert len(declared) >= 16, (
        f"治目声明的能力数异常偏少（{len(declared)}），解析可能失效")
    assert declared.get("cross_check") == [], (
        f"cross_check 的候选链不再是空链（实际 {declared.get('cross_check')}）"
        " ⇒ 若新增了候选，必须同时给它接线并把它移进白名单")


def test_red_reference_wiring_was_absent_before_this_change():
    """**RED 对照**：证明「改造前能力链没被接线」这个前提是真的。

    守卫存在的意义是「防退化」，但只有当「退化前的状态」可被证明时，
    守卫才有对照物。本用例把三个可机械验证的事实钉住：

      ① `capability_dispatch.py` 里 `register_handler` 的**真实代码调用点为 0**
         —— 改造前那唯一一处在模块 docstring 的用法示例里（不是代码）；
      ② 改动前 `recon.py` 的存活探测是**硬编码 httpx 分支**
         （`if tool_available("httpx"):`），治目的 liveness 能力链被完全绕过；
      ③ 改动后 liveness **真被注册进派发层**，且 `dispatch("liveness")`
         有真实调用点 —— 两者缺一 ⇒ 「接线」只是声明，不是事实。

    ⚠️ 第 ② 条用「旧分支仍在」判定，是因为改造刻意**保留**了
    `tool_available("httpx")` 门禁（守卫
    tests/test_batch1_disclosure_guards.py 机械盯着那一行）。
    真正的判据是第 ③ 条：**旧分支还在，但已不再是执行路径** ——
    它只负责「httpx 不可用时不打日志直接落内置探测」这一既有行为。
    """
    import ast

    cd_path = pathlib.Path(_ROOT / "src" / "vulnclaw" / "core" / "capability_dispatch.py")
    recon_path = pathlib.Path(_ROOT / "src" / "vulnclaw" / "modules" / "recon.py")

    # ① 派发层自身**没有** register_handler 的真实调用点（那唯一一处在 docstring）
    cd_tree = ast.parse(cd_path.read_text(encoding="utf-8"))
    real_calls = [
        n.lineno for n in ast.walk(cd_tree)
        if isinstance(n, ast.Call)
        and ((isinstance(n.func, ast.Name) and n.func.id == "register_handler")
             or (isinstance(n.func, ast.Attribute) and n.func.attr == "register_handler"))
    ]
    assert real_calls == [], (
        "capability_dispatch.py 里出现了 register_handler 的真实调用点 "
        f"{real_calls} —— 本守卫的前提（「登记发生在调用方」）已被打破，"
        "请重新评估本文件的白名单与断言")

    # ② ③ recon 侧：liveness 已登记 + dispatch 有真实调用点
    recon_src = recon_path.read_text(encoding="utf-8")
    assert 'register_handler("liveness", "httpx"' in recon_src, (
        "liveness/httpx 没有被登记进派发层注册表 —— "
        "「治目声明的 liveness 能力链」仍然是死数据")
    assert 'dispatch("liveness"' in recon_src, (
        "recon.py 里没有 dispatch(liveness) 调用点 —— "
        "登记了 handler 却没人派发 ⇒ 仍是「声明 ≠ 接线」")
