#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""秒级 P/R/F1 评测闭环（声明线直跑，不跑完整 scan）。

为什么需要它：
  完整 `scan.py scan` 一次约 12 分钟，改一版判据/声明不可能等 12 分钟才知道涨没涨。
  本脚本用 `SpecRunner` 直跑靶场端点（无 LLM、无编排、无爬虫），**秒级**给出
  Recall / Precision / F1，作为"改动前 vs 改动后"的即时标尺。

口径说明（避免自欺）：
  - TP：期望端点被对应声明命中
  - FN：期望端点有声明覆盖、但未命中（真漏报）
  - NA：该端点没有任何声明能覆盖（属**覆盖缺口**，不计入 FN——否则等于用
        "没写声明"冒充"漏报"，数字会失去意义）
  - FP：负样本端点被任意声明命中
  - Recall 只按 (TP+FN) 计算，NA 单独列出

用法（仓库根目录）：
    python scripts/eval_prf.py              # 起靶机 + 秒级评测
    python scripts/eval_prf.py --no-lab     # 靶机已在跑，直接评测
"""
import sys as _sys

# 布局守卫（tests/test_layout_guard.py::test_no_pycache_in_root_or_scripts）要求
# scripts/ 与仓库根不出现 __pycache__；而本脚本 import scripts/ 下的模块（local_lab 等），
# 默认行为会生成 scripts/__pycache__ ⇒ 每跑一次评测就把守卫弄红。此处关闭字节码写入。
_sys.dont_write_bytecode = True

import argparse  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import asyncio  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import collections  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import json  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import logging  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import os  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import subprocess  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import tempfile  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import sys  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import time  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import urllib.request  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import re  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from pathlib import Path  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

# [R10.11] import 期不做全局 logging.disable（2026-12-11 corpus 事故：模块级
# 副作用污染同进程其它用例的日志等级）。抑制移到 __main__ 入口，import 零副作用。

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEFAULT_TARGET = "http://127.0.0.1:8090"
LAB_PORT = 8090

# 评测防污染：FFUF 结果走 SQLite 持久缓存（24h TTL），若在评测中生效会
# 用"上一轮的缓存结果"冒充本轮检测 → P/R/F1 与耗时对照全部失真。
# 评测口径必须是无缓存全量重放，故这里强制旁路（directory_ffuf 读取此开关）。
os.environ.setdefault("VULNCLAW_FFUF_CACHE", "0")

# 真值表 expect 关键词 → 声明 id 的**分词 token**（按 `_`/`-` 切分后的片段）。
# 匹配规则：wanted 中的 token 与声明 id 的某个分词 token **精确相等**才命中。
# 教训（三版走过的坑）：
#   v1 任意子串 → "sql" 命中 `nosql_injection`、"信息泄露" 命中 `graphql_introspection`，FN/TP 全不可信；
#   v2 startswith(id) → `open_redirect` 不以 "redirect" 开头、`java_deserialization` 不以
#       "deserial" 开头，本该命中的声明全漏（/redirect、/deser 从 100% 掉到 NA）；
#   v3 分词 token 前缀 → 修好上述两点，但"前缀"在相近 token 间仍可能误配（短词撞长 token）。
#   v4（现行）分词 token **精确相等** → 最严口径；要覆盖某族就在 _ALIAS 写**完整 token**。
# 值为空列表 = 明确"当前无声明覆盖"（判 NA，而非误配到别的声明）。
_ALIAS = {
    "xss": ["xss"],
    "sql注入": ["sql", "sqli"],
    "sqli": ["sql", "sqli"],
    "ssti": ["ssti"],
    "模板注入": ["ssti"],
    "环境变量泄露": ["dotenv"],
    ".env": ["dotenv"],
    "文件上传": ["upload"],
    "nosql": ["nosql"],
    "ldap": ["ldap"],
    "开放重定向": ["redirect", "open"],
    "open redirect": ["redirect", "open"],
    "cors": ["cors"],
    "反序列化": ["deserialization", "php", "pickle"],
    "deserialization": ["deserialization", "php", "pickle"],
    # 路径遍历 == LFI 族（历史上走裸词 → 解析为空 → 端点被判 NA 而无人察觉）
    "路径遍历": ["lfi"],
    "ssrf": ["ssrf"],
    "xxe": ["xxe"],
    "实体注入": ["xxe"],
    "越权": ["idor"],
    "idor": ["idor"],
    "未授权": ["actuator"],
    "actuator": ["actuator"],
    # LFI 曾长期是"裸词"（不在 _ALIAS 里，靠分词碰巧匹配），与"漏映射"不可区分
    "lfi": ["lfi"],
    "信息泄露": [],          # 过宽 → 不映射（避免误配 graphql_introspection）
    "组件": ["component"],
    "cve": ["component"],
    "jquery": ["component"],
    "命令注入": ["cmd"],
    "cmdi": ["cmd"],
    "命令执行": ["cmd"],
    "php对象注入": ["php"],
    "pickle": ["pickle"],
    ".net": ["dotnet"],
    "dotnet": ["dotnet"],
    "源码泄露": ["git"],
    "git": ["git"],
    "存储xss": ["stored"],
    "存储型xss": ["stored"],
    "二次注入": ["second"],
    "依赖审计": ["dependency"],
    "sca": ["dependency"],
    "供应链": ["dependency"],
    "domxss": ["dom"],
    "dom xss": ["dom"],
    "dom型xss": ["dom"],
    "业务逻辑": ["biz"],
    "biz": ["biz"],
    "逻辑漏洞": ["biz"],
    # 密钥/凭证泄露（规则来自 gitleaks，经 build_external_sigs.py 注入）
    "密钥泄露": ["secret"],
    "密钥": ["secret"],
    "凭证泄露": ["secret"],
    "secret": ["secret"],
    # 产品级框架漏洞（2026-10-30 新增声明：struts2_ognl / shiro_rememberme / jwt_none / weak_admin）
    # 此前这 7 个标签都登记在 _KNOWN_UNCOVERED（"无 X 声明"），端点被判 NA；
    # 声明落地后必须**从缺口表移到本表**，否则 _specs_for_unresolved 会把它们报成漏登记。
    "struts2": ["struts2"],
    "ognl": ["ognl"],
    "shiro": ["shiro"],
    "rememberme": ["rememberme"],
    "jwt": ["jwt"],
    "弱口令": ["weak"],
    "默认凭据": ["weak"],
    # 2026-10-30（8791 GT）：poc_meta_lab 端点级真值需要这 4 个短词。
    # token 均为对应声明 id 的首词，非泛化（不在 too_generic 集）：
    #   el→el_injection / xpath→xpath_injection / ssi→ssi_injection / host→host_header_injection
    "el": ["el"],
    "el注入": ["el"],
    "xpath": ["xpath"],
    "ssi": ["ssi"],
    "host": ["host"],
    "crlf": ["crlf"],
    "rfi": ["rfi"],
    "log4shell": ["log4shell"],
    # 2026-10-31：内省线从 _KNOWN_UNCOVERED 迁入。
    # 旧登记的迁移理由是"GraphQLIntrospectionEngine 是样本型引擎不参与扫描"——但那是
    # **引擎线**的事实，声明线（vulnspec）根本不依赖它：graphql_introspection 声明
    # 实测在 /api/graphql?query=... 上直接命中（severity 已同步对齐到 Medium）。
    # 标签继续留在缺口表里 = 把一条能检出的端点当成"无覆盖"剔出 Recall 分母。
    # 防退化的判据不靠 blanket 禁令，而靠 test_graphql_family_mapping_is_not_catch_all
    # 对声明自身做自证（require_content_type=json + patterns 必须全是 JSON 键锚定形态）。
    "内省": ["graphql"],
}

# 已知"当前无声明覆盖"的标签 —— 与 _ALIAS 中"值为空列表"是同一语义，但**拆开登记**：
# 为什么必须拆开：_ALIAS 里写 `[]` 和"这个标签根本没登记"在旧口径下走的是同一条路径
# （裸词 → 分词匹配 → 大概率匹配不到 → 静默返回 [] → 端点被判 NA → 悄悄剔出 Recall 分母）。
# 也就是说，"漏映射"和"已知功能缺口"产出的数字完全一样，排查时无从区分。
# 拆开后：既不在 _ALIAS 也不在 _KNOWN_UNCOVERED 的标签 = **漏登记**，评测器必须报出来
# （见 _unknown_labels），而 _KNOWN_UNCOVERED 里的 = 已确认的功能缺口（不是口径 bug）。
_KNOWN_UNCOVERED = {
    "信息泄露": "过宽（任何端点都能套上），刻意不映射以免误配 graphql_introspection",
    "反射型xss": "子标签，端点已带 XSS；若无 XSS 则需 xss_reflect 覆盖",
    "编码绕过": "XSS 绕过手法标签，非独立漏洞族",
    "时间盲注": "子标签，端点已带 SQLi；若无 SQLi 则需 sqli_time_blind 覆盖",
    # jwt / 弱口令 / 默认凭据 / struts2 / ognl / shiro / rememberme 已于 2026-10-30
    # 随 4 条新声明（jwt_none / weak_admin / struts2_ognl / shiro_rememberme）迁入 _ALIAS。
    # 留下的都是"真·无覆盖"或子标签。
    "负数金额": "业务逻辑子标签，端点已带 逻辑漏洞",
    "金额不守恒": "业务逻辑子标签，端点已带 逻辑漏洞",
    "重复领取": "业务逻辑子标签，端点已带 逻辑漏洞",
    "一次性不变量": "业务逻辑子标签，端点已带 逻辑漏洞",
    "状态跳跃": "业务逻辑子标签，端点已带 逻辑漏洞",
    "未授权支付": "业务逻辑子标签，端点已带 逻辑漏洞",
    "重置口令": "业务逻辑子标签，端点已带 逻辑漏洞",
    # 2026-10-31：「内省」已迁入 _ALIAS（见该表末尾注释）—— 声明线实测可检出，
    # 继续登记为缺口等于把能检出的端点剔出 Recall 分母。留此记录防止被改回去。
}

# 负样本 FP 判定中被豁免的"安全头缺失"型声明（**显式白名单**）。
# 历史写法是 `if getattr(d.detect, "header_absent", False): continue` —— 那是"凡带
# header_absent 标记的一律豁免"，是个会随判据增长而自动扩口的洞：哪天新增一条
# header_absent 型声明（比如 cookie_flags_missing），它也会被静默豁免，负样本上
# 的真实 FP 就再也测不出来。改成显式 id 白名单后，新增的 header_absent 声明
# 默认参与 FP 判定，必须由人显式加入本集合才豁免（守卫会盯住这个集合的变动）。
_NEG_SKIP_HEADER_ABSENT_IDS = frozenset({"missing_security_headers"})

# 严重级别序（用于校验"命中结论的严重级是否低于真值要求"）
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# 弱证据 type 标记词：type 串里出现这些 ⇒ 只是观测线索/回显，不给 Medium 保底档。
# （CRLF 弱证据已按 task-1 在引擎侧降为 `crlf_body_echo_weak` 类 method/type；
#  这里兜住其它引擎未来可能出现的同类命名。）
_WEAK_TYPE_RE = re.compile(
    r"weak|回显|观测|线索|candidate|待确认|疑似|低置信|echo|probe|hint|info",
    re.IGNORECASE,
)


def _severity_rank(sev: str) -> int:
    return _SEV_RANK.get(str(sev or "").strip().lower(), -1)


def _log(msg: str) -> None:
    print(f"[eval] {msg}", flush=True)


def _alive(url: str, timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False


def _port_listening(url: str) -> bool:
    """TCP 层端口是否可连接（与 HTTP 是否正常响应无关）。

    2026-09-15 修复实例堆积：local_lab 用 ThreadingHTTPServer（SO_REUSEADDR），
    允许多个进程绑同一端口。若端口被僵尸实例占用（TCP 可连但 HTTP 不响应），
    再 Popen 新实例只会叠加 —— 请求被随机分发到僵尸，表现为"靶机时好时坏"。
    """
    from urllib.parse import urlparse as _up
    import socket
    try:
        p = _up(url)
        host = p.hostname or "127.0.0.1"
        port = p.port or (443 if p.scheme == "https" else 80)
        with socket.create_connection((host, port), timeout=1.5):
            return True
    except OSError:
        return False


def _spawn_and_wait(script: str, probe_url: str, label: str) -> bool:
    """Popen 拉起靶场脚本并轮询就绪 —— **本文件唯一的 subprocess 直连点**。

    2026-10-31 合并：`_ensure_lab`（local_lab）与 `_ensure_lab_generic`
    （hard/mega/meta）原本各写一份 Popen，把 scripts/ 直连 subprocess 额度
    从 35 顶到 36，撞上 `tests/test_tool_wiring_regressions.py:1097`
    `test_direct_subprocess_calls_do_not_grow`。合并成单点：既守住 35 的额度，
    也免掉两份逻辑各自漂移（轮询次数/DEVNULL/就绪判定只此一处）。
    """
    _log(f"拉起 {label} ({script}) ...")
    subprocess.Popen(
        [sys.executable, str(HERE / script)],
        cwd=str(HERE), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(24):
        time.sleep(0.5)
        if _alive(probe_url):
            _log(f"{label} 已就绪: {probe_url}")
            return True
    return False


def _ensure_lab() -> bool:
    if _alive(DEFAULT_TARGET):
        _log(f"靶机已存活: {DEFAULT_TARGET}")
        return True
    # 端口已被占用但不响应 HTTP → 僵尸实例，绝不再叠加（提示清理而非拉起）。
    if _port_listening(DEFAULT_TARGET):
        _log("端口已被占用但 HTTP 不响应 —— 疑似僵尸 local_lab 实例（历史堆积）。")
        _log("请先清理再跑：powershell -c \"Get-CimInstance Win32_Process -Filter \\\"Name='python.exe'\\\" | ? { $_.CommandLine -like '*local_lab*' } | % { Stop-Process -Id $_.ProcessId -Force }\"")
        return False
    return _spawn_and_wait("local_lab.py", DEFAULT_TARGET, "local_lab")


def _load_expected():
    sys.path.insert(0, str(HERE))
    import local_lab  # type: ignore
    return local_lab.EXPECTED_FINDINGS


# ---- 自建靶场多选（2026-10-31，CI 门禁 1→4 扩建）----
# 每个 lab = (target, 拉起脚本文件名, EXPECTED_FINDINGS 取法)。
# mega-logic 只评逻辑差分线（LOGIC_BASELINE），与 hard 主线拆开各挂各的阈值
# （hard 0.95 硬门禁 / logic 低阈值黄灯——已知缺口保留分母，不伪装通过）。
_LAB_REGISTRY = {
    "local": None,  # 走原 _ensure_lab() 路径
    "hard": ("http://127.0.0.1:8091", "hard_lab.py"),
    "mega": ("http://127.0.0.1:8092", "mega_lab.py"),
    "mega-logic": ("http://127.0.0.1:8092", "mega_lab.py"),
    "meta": ("http://127.0.0.1:8791", "poc_meta_lab.py"),
}


def _load_lab_expected(lab: str):
    """按 --lab 名直读对应靶场模块的 EXPECTED_FINDINGS / LOGIC_BASELINE。"""
    spec = _LAB_REGISTRY.get(lab)
    if spec is None:
        return None
    base, script = spec
    sys.path.insert(0, str(HERE))
    if lab == "mega-logic":
        import mega_lab  # type: ignore
        return mega_lab.LOGIC_BASELINE
    mod_name = script[:-3]
    import importlib
    mod = importlib.import_module(mod_name)  # type: ignore
    base_url = _LAB_REGISTRY[lab][0]
    if lab == "mega":
        # mega_lab 无 EXPECTED_FINDINGS 常量：真值 = hard_lab(10) + LOGIC_BASELINE(4)
        # 合并口径与其 /__baseline__ 端点（mega_lab._send_baseline）完全一致。
        import mega_lab, hard_lab  # type: ignore
        merged = {
            "target": base_url,
            "endpoints": dict(hard_lab.EXPECTED_FINDINGS.get("endpoints", {})),
            "negatives": dict(hard_lab.EXPECTED_FINDINGS.get("negatives", {})),
        }
        merged["endpoints"].update(mega_lab.LOGIC_BASELINE.get("endpoints", {}))
        merged["negatives"].update(mega_lab.LOGIC_BASELINE.get("negatives", {}))
        return merged
    expected = dict(mod.EXPECTED_FINDINGS)  # type: ignore[attr-defined]
    expected.setdefault("target", base_url)
    return expected


def _ensure_lab_generic(lab: str) -> bool:
    """按 _LAB_REGISTRY 拉起/探活非 local 靶场（复用 _alive 探测）。

    探活路径带一个真实端点而不是裸根 URL：poc_meta_lab 根路径 404（无 / 路由），
    裸根探测会误判"僵尸实例"——2026-10-31 实测 8791 根 404、/api/safe 200。
    """
    base, script = _LAB_REGISTRY[lab]
    probe_url = base.rstrip("/") + ("/api/safe?c=ping" if lab == "meta" else "/")
    if _alive(probe_url):
        _log(f"靶机已存活: {base} ({lab})")
        return True
    if _port_listening(base):
        _log(f"端口已被占用但 HTTP 不响应 —— 疑似僵尸 {lab} 实例（历史堆积），请先清理。")
        return False
    return _spawn_and_wait(script, probe_url, lab)


# ================================================================
# 外部测试集（别人的漏洞样本）接入
# ================================================================
# 为什么只认一种格式：外部靶场（DVWA/Juice Shop/WAVSEP）、别人的数据集、
# 客户授权的真实目标，差别只在 "target + 端点级真值"，评测逻辑完全一致。
# 因此外部测试集统一表达为与 `local_lab.EXPECTED_FINDINGS` **同构**的清单：
#   {"name": str, "target": url,
#    "endpoints": {"/path?q=": {"expect": [...], "min_severity": ..., "tier": "base|hard"}},
#    "negatives": {"/path": "说明"}}
# 这样自建靶场的真值表可以直接当外部清单跑，外部清单也可直接喂给本地评测。
def _load_manifest(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"[eval] 外部清单不存在: {path}")
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise SystemExit("[eval] 读取 yaml 清单需要 PyYAML（或改用 .json）")
        data = yaml.safe_load(raw)
    else:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"[eval] 清单不是合法 JSON: {exc}")
    if not isinstance(data, dict) or not data.get("target"):
        raise SystemExit("[eval] 清单格式错误：必须是含 target/endpoints 的映射")
    if not isinstance(data.get("endpoints", {}), dict):
        # benchmark.py 的剧本是"类别级"（expected_vulns），没有端点级真值 →
        # 直接拒绝：拿它算端点级 P/R/F1 只会产出看似有据、实则无据的数字。
        raise SystemExit(
            "[eval] 该清单是**类别级剧本**（无端点级真值），不能算 P/R/F1。\n"
            "       它只能由 `scripts/benchmark.py --mode eval` 消费（需完整扫描报告）。\n"
            "       要用于本评测，请改写成端点级真值：\n"
            '       "endpoints": {"/path?q=": {"expect": ["XSS"], "tier": "hard"}}'
        )
    # 隔离真值（quarantined）：曾经确认、但**现已无法复核**的端点（目标 5xx / 下线 / 改版）。
    # 不计入 TP/FN —— 否则真值失效会被伪装成"扫描器漏报"，污染验收结论。
    # 这里显式播报，避免"悄悄忽略"变成另一种静默失真。
    _q = data.get("quarantined")
    if isinstance(_q, dict) and _q:
        print(f"[eval] ⚠️ 清单含 {len(_q)} 条**隔离真值**（未计入 TP/FN）：")
        for _ep, _why in _q.items():
            print(f"        {_ep} <- {str(_why)[:90]}")
    return data


async def _reset_runtime_state_between_rounds() -> None:
    """评测 --repeat 每轮开头：清掉跨轮共享的可变状态，保证每轮从干净 HTTP 状态出发。

    根因（2026-09-18）：SpecRunner 默认 session=None，async_get 在 utils.py:546 落到
    共享 aiohttp 会话 `_SHARED_SESSION`；评测进程全程不关它，于是跨轮共享会话的连接复用 /
    默认头(cookie)污染 / 代理池漂移残留，导致"同进程重复跑同目标结果不一致"。每轮重置即可
    消除整类非确定性。失败一律静默跳过（重置本身是尽力而为，不应阻断评测）。
    """
    try:
        from vulnclaw.core.utils import close_shared_session
        await close_shared_session()
    except Exception:  # noqa: BLE001
        pass
    try:
        from vulnclaw.core.proxy_pool import reset_proxy_pool
        reset_proxy_pool()
    except Exception:  # noqa: BLE001
        pass
    for _mod, _fn in (("vulnclaw.core.oob_channel", "reset_oob_breaker"),
                      ("vulnclaw.core.context", "reset_scan_context")):
        try:
            mod = __import__(_mod, fromlist=[_fn])
            getattr(mod, _fn)()
        except Exception:  # noqa: BLE001
            pass
    # 2026-11-08（D7）：引擎实例挂在 core.scanner._ENGINES 进程级缓存上，
    # `_waf_blocked_count` / `_waf_bypass_failed` 跨轮继承 ⇒ 上一轮被拦两次，
    # 这一轮 `_WAF_BLOCK_BAIL=2` 立刻触发、整个参数的检测被提前 break。
    # 实测后果：同一目标同参数命中率在 3/6 与 4/9 之间抖动。
    try:
        from vulnclaw.engines.base import reset_waf_runtime_state
        reset_waf_runtime_state()
    except Exception:  # noqa: BLE001
        pass


def _host_of(url: str) -> str:
    from urllib.parse import urlparse as _up
    try:
        return (_up(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_loopback_or_local(url: str) -> bool:
    """回环 / 本机 / 私网地址视为"自有环境"，无需额外授权声明。"""
    h = _host_of(url)
    if not h:
        return False
    if h in ("localhost", "::1", "0.0.0.0"):
        return True
    if h.startswith("127.") or h.endswith(".local"):
        return True
    if h.startswith("192.168.") or h.startswith("10."):
        return True
    if h.startswith("172."):
        try:
            return 16 <= int(h.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False


async def _preflight(url):
    """连通性预检——必须用**与执行器同一套 HTTP 层**（async_get）。

    踩过的坑（2026-09-12）：用 urllib 预检不走 settings.proxy，而执行器走；
    于是 .env 里配了未启动的 Burp 代理时"预检通过、执行器全挂在代理上"，
    真实目标上整条线静默返回 0 命中，被误读成"目标干净"。
    预检复用 async_get 才能在执行前把代理/网络故障暴露出来（fail-closed）。
    返回 (ok, detail)。
    """
    sys.path.insert(0, str(ROOT / "src"))
    try:
        from vulnclaw.core.utils import async_get
    except Exception as exc:  # noqa: BLE001
        return False, f"导入 HTTP 层失败: {exc}"
    try:
        status, text, _ = await async_get(url, session=None, timeout=10, no_retry=True)
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"
    if status == 0:
        return False, str(text)[:200]
    return True, f"HTTP {status}"


class _OobListener:
    """本地带外回连监听器：只用于**本地闭环验证** OOB（带外）oracle。

    真实场景的回调通道是交互式 DNS/HTTP（interactsh 等），靶场无法闭环；
    本地监听器让"盲 SSRF / 盲命令注入"的判据在靶机上**可证伪、可回归**。
    """

    def __init__(self, hits_file: str):
        self.hits_file = hits_file
        self.port = 0
        self._srv = None

    def start(self) -> int:
        import http.server
        import threading
        hits = self.hits_file

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                try:
                    with open(hits, "a", encoding="utf-8") as fh:
                        fh.write(self.path + "\n")
                except OSError:
                    pass
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                try:
                    self.wfile.write(b"ok")
                except OSError:
                    pass

            def log_message(self, *args):  # 静音访问日志
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port = int(self._srv.server_address[1])
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self.port

    def stop(self) -> None:
        try:
            if self._srv is not None:
                self._srv.shutdown()
                self._srv.server_close()
        except Exception:  # noqa: BLE001
            pass


def _start_local_oob(base: str):
    """仅当目标是本机/私网（能被我们的监听器回连）时启用 OOB 本地闭环。

    外部目标回连不到 127.0.0.1 → 绝不能启用（否则每个 oob 声明要白等 OOB_WAIT_SECONDS）。
    返回 (listener, hits_file) 或 (None, "")。
    """
    if not _is_loopback_or_local(base):
        return None, ""
    try:
        sys.path.insert(0, str(ROOT / "src"))
        from vulnclaw.config import settings as _st
        fd, hits = tempfile.mkstemp(prefix="oob_hits_", suffix=".txt")
        os.close(fd)
        listener = _OobListener(hits)
        listener.start()
        _st.oob_base_url = f"http://127.0.0.1:{listener.port}"
        _st.oob_hits_file = hits
        _log(f"OOB 本地闭环已启用: {_st.oob_base_url}")
        return listener, hits
    except Exception as exc:  # noqa: BLE001
        _log(f"OOB 本地监听不可用（oob 型声明将 fail-closed 跳过）: {exc}")
        return None, ""


def _stop_local_oob(listener, hits_file: str) -> None:
    if listener is not None:
        listener.stop()
    if hits_file:
        try:
            os.unlink(hits_file)
        except OSError:
            pass


_FAIL_REASONS: "collections.Counter" = collections.Counter()


def _short_reason(text) -> str:
    """把失败响应文本压成可归类的短标签（`[REQUEST-XXX]` 闸门名 / 异常名 / 前 40 字）。"""
    s = str(text or "").strip()
    m = re.match(r"\[REQUEST-([A-Z]+)\]", s)
    if m:
        return "gate:" + m.group(1)
    if "Timeout" in s:
        return "timeout"
    if not s:
        return "status0(空文本)"
    return s[:40]


def _install_http_error_recorder() -> None:
    """给 SpecRunner 用的 async_get/async_post 包一层，**分类统计** status=0 的原因。

    为什么需要：`SpecRunner.request_errors` 只给**计数**，不给原因 —— `_send()` 把异常
    也统一吞成 `(0,"",{})`（只写 debug 日志）⇒ 与"闸门短路（[REQUEST-BUDGET]/
    [REQUEST-BREAKER]，同样是 status 0）"在结果里完全无法区分，排查"端点 ERR"只能盲猜。
    实测（2026-09-30）：133 次失败里混着预算短路/熔断/异常三类，分类后才能定位。
    只包 runner 模块内绑定的那两个名字（**不改被测代码**）。
    """
    try:
        from vulnclaw.core.vulnspec import runner as _r
    except Exception:  # noqa: BLE001
        return
    for _name in ("async_get", "async_post"):
        _orig = getattr(_r, _name, None)
        if _orig is None or getattr(_orig, "_prf_recorded", False):
            continue

        def _make(inner):
            async def _rec(*a, **k):
                try:
                    resp = await inner(*a, **k)
                except Exception as exc:  # noqa: BLE001 - 记录后原样抛出，不改变语义
                    _FAIL_REASONS[f"异常:{type(exc).__name__}"] += 1
                    raise
                if isinstance(resp, tuple) and resp and resp[0] == 0:
                    _FAIL_REASONS[_short_reason(resp[1])] += 1
                return resp
            _rec._prf_recorded = True
            return _rec

        setattr(_r, _name, _make(_orig))


def _disable_http_dedup() -> None:
    """评测进程关闭请求去重（仅本次进程，不写 .env），并打印以保证可审计。

    为什么必须关：`.env` 里 `HTTP_DEDUP_ENABLED=true` 会让**相同请求在 600s 内只发一次**，
    重复探针直接返回 `[REQUEST-DEDUPLICATED]`（status=0）⇒ 被 SpecRunner 计成
    `request_errors` ⇒ 端点判为 ERR"结论不可信"。
    实测（2026-09-30）：133 次失败中 **132 次是去重短路**，2 个端点被单列。
    测"检出能力"必须让每个探针**真的发出去**——去重是生产端的省流量优化，属测量噪声。
    （注：`vulnclaw.config.settings` 经 `config/__init__.py` 重导出后解析到的是
    Settings **实例**而非模块，故此处直接改属性即生效。）
    """
    try:
        sys.path.insert(0, str(ROOT / "src"))   # 与 _disable_proxy 一致：此阶段 src 可能还不在 sys.path
        from vulnclaw.config import settings as _st
        _st.http_dedup_enabled = False
        _log("评测：已关闭请求去重（HTTP_DEDUP_ENABLED，仅本次进程）")
    except Exception as exc:  # noqa: BLE001
        _log(f"关闭请求去重失败（忽略）: {exc}")


def _reset_http_gates() -> None:
    """重置进程级 HTTP 闸门（单目标请求预算 / 失败熔断器）——**每个端点探测前**调用。

    ⚠️ 必须每个端点都重置（2026-09-30 实测定位）：生产扫描的请求预算按**已发现端点数**
    自动分档（`core.utils.note_target_scale`，由 recon/爬虫上报，见 .env HTTP_BUDGET_TIERS），
    而评测**没有爬虫阶段** ⇒ 资产数恒为 0 ⇒ **恒落最小档 budget=300**。72 个真值端点
    共用一个 300 次预算 ⇒ 后半段请求全部被 `[REQUEST-BUDGET]` 短路（status=0 ⇒ 被
    SpecRunner 计为 request_errors）⇒ 端点被记 ERR、"未命中"结论不可信。
    实测症状：**161 次请求失败 + 2 个端点不可信，而真实检出率其实是 100%**。
    失败熔断器同理会跨端点累积（同为进程级全局、键 `_target_host` 不含端口）。静默失败
    （重置是尽力而为，不应阻断评测）。
    """
    try:
        from vulnclaw.core.utils import reset_http_breaker, reset_http_budget
        reset_http_budget()
        reset_http_breaker()
    except Exception:  # noqa: BLE001
        pass


def _disable_proxy() -> None:
    """--no-proxy：显式关闭 settings.proxy / 代理池，用于外部测试集验收。

    只影响本次进程（不写 .env），且打印出来保证可审计。
    """
    sys.path.insert(0, str(ROOT / "src"))
    try:
        from vulnclaw.config import settings as _st
        _st.proxy = None
        _st.proxy_list = []
        _log("--no-proxy：已关闭 settings.proxy 与代理池（仅本次进程）")
    except Exception as exc:  # noqa: BLE001
        _log(f"--no-proxy 设置失败（忽略）: {exc}")


def _specs_for(expect_words, builtin_specs):
    """按真值表 expect 关键词挑出相关声明（**id 分词 token 前缀匹配**；无匹配 → NA）。"""
    wanted = []
    for w in expect_words or []:
        ks = str(w).lower()
        wanted.extend(_ALIAS[ks] if ks in _ALIAS else [ks])
    if not wanted:
        return []
    picked = []
    for d in builtin_specs:
        did = str(getattr(d, "id", "")).lower()
        toks = re.split(r"[_\-]", did)
        if any(w and any(tok == w for tok in toks) for w in wanted):
            picked.append(d)
    return picked


def _resolve_labels(expect_words):
    """把真值 expect 标签解析成结构化结论（**不做 spec 匹配**，便于守卫静态审计）。

    返回 (wanted_tokens, unresolved, uncovered)：
      - wanted_tokens：参与 spec 匹配的分词 token（_ALIAS 值）
      - unresolved：既不在 _ALIAS 也不在 _KNOWN_UNCOVERED 的标签 ⇒ **漏登记**（口径 bug）
      - uncovered：命中 _KNOWN_UNCOVERED 的标签 ⇒ 已确认的功能缺口（不是 bug）
    为什么要分开：旧口径下"漏映射"和"已知缺口"都产出空列表 → 端点被判 NA →
    Recall 分母悄悄缩小，两者在数字上完全无法区分。
    """
    wanted, unresolved, uncovered = [], [], []
    for w in expect_words or []:
        ks = str(w).lower()
        if ks in _ALIAS:
            wanted.extend(_ALIAS[ks])
        elif ks in _KNOWN_UNCOVERED:
            uncovered.append(str(w))
        else:
            unresolved.append(str(w))
    return wanted, unresolved, uncovered


def _specs_for_unresolved(expect_words) -> list:
    """返回该端点上"漏登记"的标签（守卫与评测器共用同一判定，避免两套口径漂移）。"""
    return _resolve_labels(expect_words)[1]


# ---- 引擎线（老范式）映射：expect 关键词 → 引擎类路径 ----
# 用于双线对照：同一样本，声明线检出 vs 引擎线检出。空列表 = 该族无引擎覆盖。
_ENGINE_MAP = {
    # 2026-10-31：模块路径按真实文件名校正。旧值一律指向不存在的
    # `vulnclaw.engines.web_engines` / `auth_engines` / `net_engines` / `input_engines`，
    # `_engine_any_hit` 里 import 全部抛异常被静默吞掉 ⇒ 引擎线整片 NA、FN 无法归因。
    "xss": ["vulnclaw.engines.web_xss_engines.XSSEngine"],
    "sql注入": ["vulnclaw.engines.web_injection_engines.SQLiEngine"],
    "sqli": ["vulnclaw.engines.web_injection_engines.SQLiEngine"],
    "ssti": ["vulnclaw.engines.web_injection_engines.SSTIEngine"],
    "模板注入": ["vulnclaw.engines.web_injection_engines.SSTIEngine"],
    "nosql": ["vulnclaw.engines.web_injection_engines.NoSQLEngine"],
    "ldap": ["vulnclaw.engines.input_injection_engines.LDAPEngine"],
    "开放重定向": ["vulnclaw.engines.http_engines.OpenRedirectEngine"],
    "open redirect": ["vulnclaw.engines.http_engines.OpenRedirectEngine"],
    "cors": ["vulnclaw.engines.input_header_engines.CORSEngine"],
    "反序列化": ["vulnclaw.engines.deserialization.DeserializationEngine"],
    "deserialization": ["vulnclaw.engines.deserialization.DeserializationEngine"],
    "ssrf": ["vulnclaw.engines.net_ssrf_engines.SSRFEngine"],
    "xxe": ["vulnclaw.engines.net_ssrf_engines.XXEEngine"],
    "实体注入": ["vulnclaw.engines.net_ssrf_engines.XXEEngine"],
    "越权": ["vulnclaw.engines.auth_idor_engines.IDOREngine"],
    "idor": ["vulnclaw.engines.auth_idor_engines.IDOREngine"],
    "文件上传": ["vulnclaw.engines.input_content_engines.FileUploadEngine"],
    "lfi": ["vulnclaw.engines.web_file_engines.LFIEngine"],
    "路径遍历": ["vulnclaw.engines.web_file_engines.LFIEngine"],
    "cmdi": ["vulnclaw.engines.web_injection_engines.CMDIEngine"],
    "命令注入": ["vulnclaw.engines.web_injection_engines.CMDIEngine"],
    # 以下族旧表整片缺失 ⇒ 这些端点在引擎线上恒判 NA（缺口被藏进分母）：
    "el": ["vulnclaw.engines.input_injection_engines.ELInjectionEngine"],
    "el注入": ["vulnclaw.engines.input_injection_engines.ELInjectionEngine"],
    "xpath": ["vulnclaw.engines.web_advanced_engines.XPathInjectionEngine"],
    "ssi": ["vulnclaw.engines.web_advanced_engines.SSIInjectionEngine"],
    "rfi": ["vulnclaw.engines.web_injection_engines.RFIEngine"],
    "log4shell": ["vulnclaw.engines.framework_zero_day_engines.Log4ShellEngine"],
    "log4j": ["vulnclaw.engines.framework_zero_day_engines.Log4ShellEngine"],
    "host": ["vulnclaw.engines.http_engines.HostHeaderEngine"],
    "host头": ["vulnclaw.engines.http_engines.HostHeaderEngine"],
    "crlf": ["vulnclaw.engines.input_header_engines.CRLFEngine"],
    "dotnet": ["vulnclaw.engines.dotnet_deserialization.DotNetDeserializationEngine"],
    ".net": ["vulnclaw.engines.dotnet_deserialization.DotNetDeserializationEngine"],
    "pickle": ["vulnclaw.engines.deserialization.DeserializationEngine"],
    "php对象注入": ["vulnclaw.engines.deserialization.DeserializationEngine"],
    "内省": ["vulnclaw.engines.net_graphql_engines.GraphQLEngine"],
    "业务逻辑": ["vulnclaw.engines.input_business_engines.BusinessLogicEngine",
                  "vulnclaw.engines.business_logic_engine.BusinessLogicEngine"],
    # 逻辑漏洞族（mega_lab 8092 的 4 条剧本线）。
    # 注意：`invariant_diff_engine.InvariantDiffEngine` **不是 BaseEngine 子类**
    # （只有 diagnose()/kind_map，是被 BusinessLogicEngine 等消费的判定库），
    # 引擎线的 `_engine_any_hit` 按 check() 调用，够不到它 ⇒ 这里只登记真引擎。
    "逻辑漏洞": ["vulnclaw.engines.input_business_engines.BusinessLogicEngine",
                  "vulnclaw.engines.business_logic_engine.BusinessLogicEngine"],
    "负数金额": ["vulnclaw.engines.input_business_engines.BusinessLogicEngine",
                  "vulnclaw.engines.business_logic_engine.BusinessLogicEngine"],
    "金额不守恒": ["vulnclaw.engines.input_business_engines.BusinessLogicEngine",
                  "vulnclaw.engines.business_logic_engine.BusinessLogicEngine"],
    "重复领取": ["vulnclaw.engines.input_business_engines.BusinessLogicEngine",
                  "vulnclaw.engines.business_logic_engine.BusinessLogicEngine"],
    "一次性不变量": ["vulnclaw.engines.input_business_engines.BusinessLogicEngine",
                  "vulnclaw.engines.business_logic_engine.BusinessLogicEngine"],
    "状态跳跃": ["vulnclaw.engines.state_chain.StateChainEngine"],
    "未授权支付": ["vulnclaw.engines.state_chain.StateChainEngine"],
    "重置口令": ["vulnclaw.engines.auth_credential_engines.PasswordResetEngine"],
    # 认证/凭据族
    "jwt": ["vulnclaw.engines.auth_token_engines.JWTEngine"],
    "弱口令": ["vulnclaw.engines.auth_credential_engines.WeakCredentialEngine"],
    "默认凭据": ["vulnclaw.engines.auth_credential_engines.WeakCredentialEngine"],
    # XSS 细分：反射/编码走同一个 XSSEngine，DOM/存储各有独立引擎
    "反射型xss": ["vulnclaw.engines.web_xss_engines.XSSEngine"],
    "编码绕过": ["vulnclaw.engines.web_xss_engines.XSSEngine"],
    "domxss": ["vulnclaw.engines.web_xss_engines.XSSEngine"],
    "存储xss": ["vulnclaw.engines.stored_tracker.StoredPayloadTrackerEngine"],
    "二次注入": ["vulnclaw.engines.stored_tracker.StoredPayloadTrackerEngine",
                 "vulnclaw.engines.state_chain.StateChainEngine"],
    "时间盲注": ["vulnclaw.engines.web_injection_engines.SQLiEngine"],
    # 信息泄露 / 组件族
    "密钥泄露": ["vulnclaw.engines.input_content_engines.InfoLeakEngine"],
    "源码泄露": ["vulnclaw.engines.leak_logic_engines.SourceCodeLeakEngine"],
    "git": ["vulnclaw.engines.leak_logic_engines.SourceCodeLeakEngine"],
    "环境变量泄露": ["vulnclaw.engines.input_content_engines.InfoLeakEngine"],
    ".env": ["vulnclaw.engines.input_content_engines.InfoLeakEngine"],
    "actuator": ["vulnclaw.engines.leak_logic_engines.SpringActuatorEngine"],
    "信息泄露": ["vulnclaw.engines.input_content_engines.InfoLeakEngine"],
    "组件": ["vulnclaw.engines.logic_leak_engines_2.JsLibraryCveEngine"],
    "cve": ["vulnclaw.engines.logic_leak_engines_2.JsLibraryCveEngine"],
    "jquery": ["vulnclaw.engines.logic_leak_engines_2.JsLibraryCveEngine"],
    "依赖审计": ["vulnclaw.engines.dependency_manifest_engine.DependencyManifestEngine"],
    # 中间件框架族
    "shiro": ["vulnclaw.engines.framework_zero_day_engines_2.ShiroRememberMeEngine"],
    "rememberme": ["vulnclaw.engines.framework_zero_day_engines_2.ShiroRememberMeEngine"],
    "struts2": ["vulnclaw.engines.framework_zero_day_engines.Struts2OGNLEngine"],
    "ognl": ["vulnclaw.engines.framework_zero_day_engines.Struts2OGNLEngine"],
    "未授权": [],
}


def _engines_for(expect_words):
    got = []
    for w in expect_words or []:
        ks = str(w).lower()
        for p in (_ENGINE_MAP[ks] if ks in _ENGINE_MAP else []):
            if p not in got:
                got.append(p)
    return got


def _benign_url(url: str) -> str:
    """把 URL 里每个 query 参数值替换成无害值 `1`，保留参数名与个数。

    用途：引擎线评测取 baseline 时必须用**干净请求**，否则「基线」本身就是
    注入后的响应，任何与基线比对式的判定（差异长度/状态/回显）都会恒为「无差异」。
    无 query 的 URL 原样返回。
    """
    from urllib.parse import urlparse, urlunparse

    p = urlparse(url)
    if not p.query:
        return url
    pairs = [f"{kv.split('=')[0]}=1" for kv in p.query.split("&") if kv]
    return urlunparse(p._replace(query="&".join(pairs)))


def _strong_hit(res) -> bool:
    """弱证据不算命中 —— 至少一条 finding 达到"可用证据"档才算 TP。

    2026-10-31 修三（task-2 / 弱证据虚高）：
      旧口径是 `if res:` —— 只要引擎返回非空 list 就算命中。后果：
        · Info / Low 档且未确认的"观测线索"被算成 TP ⇒ TP 虚高；
        · 一旦这类弱证据端点被挪进 negatives，立刻变成 FP —— 同一份判据
          在正负样本上给出自相矛盾的结论。
      新口径（三条任一成立即算命中）：
        ① `confirmed is True`（已被差分/OOB/跨身份等强通道证实）
        ② `is_candidate is True`（引擎已自证本族判据可达，如 IDOR 参数存在性）
        ③ `severity` 档位 >= Medium（复用 _SEV_RANK / _severity_rank）
      全部是 Info/Low 且未 confirmed/is_candidate ⇒ 不算命中。

    为什么要留②③：`auth_idor_engines.py:154` 的候选参数、以及 admission 型
    finding 常常**不带 confirmed 字段但 severity 已是 Medium+**，砍掉会误伤
    真实弱可观测漏洞。三条是"或"关系，任一够强即承认检出能力。
    """
    items = res if isinstance(res, list) else ([res] if res else [])
    for f in items:
        if not isinstance(f, dict):
            continue
        if f.get("confirmed") is True:
            return True
        if f.get("is_candidate") is True:
            return True
        if f.get("rce_confirmed") is True:
            return True
        if _severity_rank(f.get("severity")) >= _SEV_RANK.get("medium", 2):
            return True
        # 引擎手拼 dict 缺 severity 是历史形态（XXE/SSTI/NoSQL/EL/RFI 等引擎
        # 的 check() 直接 return {'type': ..., 'evidence': ...}，不走统一
        # _finding()，severity 字段从来没写过）。这类 finding 的 type 串
        # （如 'SSTI-L3 RCE验证'、'NoSQL注入(MongoDB $ne)'）本身就是引擎的
        # 注入确认结论 —— 只有证据（错误页/回显/命令执行）成立时才构造，
        # 等价于 Medium+。仅当 type 不含弱证据标记词时才给保底档。
        #
        # 2026-11-01 真实站点 FP（example.com 实测）：保底档此前**不看 severity
        # 是否显式给出** ⇒ 引擎明确自评 `severity: "Info"` 的「虚拟主机发现」
        # 也走保底档被算成强命中，与上面③「Info 档不算命中」的口径直接矛盾。
        # 修法：只有 severity **缺失/无法识别**时才走 type 保底档；显式给了
        # Low/Info 的 finding 一律以引擎自评为准。
        if _severity_rank(f.get("severity")) >= 0:
            continue
        _t = str(f.get("type") or "")
        if _t and not _WEAK_TYPE_RE.search(_t):
            return True
    return False


def _hit_note(res) -> str:
    """2026-12-03 P4：命中 finding 的客观证据摘要（type/evidence/severity/confirmed），全部来自引擎真实产出。"""
    items = res if isinstance(res, list) else ([res] if res else [])
    best = ""
    for f in items:
        if not isinstance(f, dict):
            continue
        parts = [str(f.get(k) or "") for k in ("type", "evidence", "severity")]
        if f.get("confirmed") is True:
            parts.append("confirmed=true")
        note = " | ".join(p for p in parts if p)[:300]
        if note and not best:
            best = note
    return best


async def _engine_any_hit(ep: str, cls_paths, base: str = DEFAULT_TARGET):  # noqa: ANN201 - returns (bool, note)
    """对单个端点跑给定引擎，任一引擎报结果即算命中（与引擎线真实调用方式一致）。

    ep 传完整 http(s) URL 时直接用（真实目标模式）；否则拼在 base 之后（靶场模式）。

    2026-10-31 修（引擎线 FN 的真实主因）：
      旧实现用**带注入 payload 的 URL** 去取 baseline（`async_get(url)`），
      引擎随后再把同一 payload 发一遍 ⇒ 两次响应自然一致 ⇒「与基线无差异」
      ⇒ check() 恒 None。实测 16 个 FN 端点里 6 个（/search /api/cmd /api/sleep
      /api/tpl /api/rfi /api/xpath）仅仅把 baseline 换成**干净基准**就立刻命中。
      这不是引擎能力缺口，是标尺自身的对照口径错了 —— 会让所有"引擎线召回"
      结论系统性偏低。
      修法：baseline 用 `_benign_url()` 把每个参数值换成 1（保留参数名与个数），
      拿"参数存在但值无害"的响应作对照；无 query 的端点保持原 URL。
    """
    import asyncio as _aio
    import importlib
    from urllib.parse import urlparse as _up
    from urllib.parse import urlunparse as _uu

    from vulnclaw.core.scanner import AntiScanDetector
    from vulnclaw.core.utils import async_get

    url = ep if ep.startswith(("http://", "https://")) else base.rstrip("/") + ep
    param = ep.split("?")[1].split("=")[0] if "?" in ep else ""
    parsed_query = _up(url).query
    try:
        baseline = await async_get(_benign_url(url), session=None, timeout=10, no_retry=True)
    except Exception:  # noqa: BLE001
        baseline = (0, "", {})

    # 靶场对照：隔离反扫描误判（与 dual_run_bench 同口径），只测检出能力
    _orig = AntiScanDetector.analyze_response
    _clean = classmethod(lambda cls, text, status, headers: {
        "is_honeypot": False, "is_fake_404": False,
        "is_rate_limited": False, "is_ip_blocked": False, "issues": []})
    AntiScanDetector.analyze_response = _clean
    try:
        for cp in cls_paths:
            try:
                mod_name, cls_name = cp.rsplit(".", 1)
                engine = getattr(importlib.import_module(mod_name), cls_name)()
                res = await _aio.wait_for(
                    engine.check(url, param, baseline, parsed_query, None), timeout=45)
                # task-2：非空 dict 不再等于命中 —— 两条路径统一走弱证据口径
                # 2026-12-03 P4: evidence note carried via _hit_note(res)
                if _strong_hit(res):
                    return True, _hit_note(res)
            except Exception:  # noqa: BLE001
                continue

        # 2026-10-31 修二（引擎线范式错配）：
        #   `check(url, param, baseline, query, session)` 是**参数级**入口；有些引擎
        #   只实现了**目标级** `scan(target, session)`（IDOREngine / HostHeaderEngine /
        #   BusinessLogicEngine / DotNetDeserializationEngine …），check() 要么继承
        #   BaseEngine 的抽象壳、要么内部要求真实调度上下文 ⇒ 恒 None。
        #   真实扫描器两条路都会走（phases_executor 既调 check 也调 scan），
        #   评测器只走 check 会把这些引擎整族判成"无能力"。
        #   实测补 scan 兜底后 IDOR 3 条 + HostHeader 1 条立刻命中，FP 仍为 0。
        #   注意：scan 只传 target（不带注入值），超时收紧，避免拖长整体评测。
        for cp in cls_paths:
            try:
                mod_name, cls_name = cp.rsplit(".", 1)
                engine = getattr(importlib.import_module(mod_name), cls_name)()
                res = await _aio.wait_for(engine.scan(url, None), timeout=60)
                # task-2：scan 兜底路径同口径（list 非空不代表证据达标）
                if _strong_hit(res):
                    return True, _hit_note(res)
            except Exception:  # noqa: BLE001 - 单引擎调用异常只跳过该引擎，继续下一个
                continue
    finally:
        AntiScanDetector.analyze_response = _orig
    return False, ""


async def _run_live(target: str, line: str = "spec", json_out: bool = False,
                    authorized: bool = False) -> int:
    """对**真实目标**跑检测（声明线 / 引擎线）。

    与靶场评测的关键差别：真实目标**没有真值表** → 本模式不产出 P/R/F1
    （无真值算出的"准确率"是自欺）。它唯一能闭环的断言是：
      真实无洞目标上应为 0 命中，出现命中即为**真实误报证据**。
    合规：非回环/私网目标必须显式 --authorized（声明已获授权），否则拒绝执行。
    """
    sys.path.insert(0, str(ROOT / "src"))
    url = target if "://" in target else "http://" + target
    if not _is_loopback_or_local(url) and not authorized:
        print("[eval] 拒绝执行：目标是外部地址，需显式 --authorized 声明已获授权。")
        return 3
    ok, detail = await _preflight(url)
    if not ok:
        print(f"[eval] 预检失败 → 未执行（不产出任何 0 命中的结论）: {url}\n       原因: {detail}")
        return 2
    _log(f"真实目标: {url}（{line} 线，预检 {detail}）")

    from vulnclaw.core.attack_surface import spec_from_url
    from vulnclaw.core.vulnspec import BUILTIN_SPECS, SpecRunner

    t0 = time.time()
    hits: list = []
    runner = SpecRunner()
    if line == "engine":
        cls_paths: list = []
        for paths in _ENGINE_MAP.values():
            for cp in paths:
                if cp not in cls_paths:
                    cls_paths.append(cp)
        _hit, _ev_note = await _engine_any_hit(url, cls_paths)
        if _hit:
            hits.append({"type": "engine_hit", "parameter": "", "severity": "",
                         "evidence": f"引擎线命中（{len(cls_paths)} 个引擎中至少 1 个报结果）"
                                     + ((" | " + _ev_note) if _ev_note else "")})
    else:
        hits = await runner.run(spec_from_url(url, "GET"), specs=list(BUILTIN_SPECS))
    req_err = getattr(runner, "request_errors", 0)

    elapsed = time.time() - t0
    if json_out:
        print(json.dumps({
            "mode": "live", "line": line, "target": url, "elapsed": round(elapsed, 1),
            "hit_count": len(hits), "hits": hits, "request_errors": req_err,
            "note": "无真值表 → 不产出 P/R/F1；真实无洞目标应为 0 命中",
        }, ensure_ascii=False, indent=2))
        return 0
    print("\n" + "=" * 64)
    print(f"  真实目标检测（{('引擎' if line == 'engine' else '声明')}线，{url}，耗时 {elapsed:.1f}s）")
    print("=" * 64)
    for f in hits:
        print(f"  · [{f.get('severity')}] {f.get('type')} @ {f.get('parameter')}"
              f"  {(f.get('evidence') or '')[:90]}")
    if not hits:
        print("  命中 0 条（真实无洞目标应为 0 —— 本模式下唯一可闭环的断言）")
    if req_err:
        print(f"  ⚠️ 请求失败 {req_err} 次（网络/代理/DNS）—— 失败请求**不等于**目标干净，"
              f"本次结论不可信；请检查 PROXY 配置或加 --no-proxy 重跑")
    print(f"  合计命中 {len(hits)} 条  |  注意：无真值表，本结果不可用于准确率结论")
    print("=" * 64)
    return 1 if (req_err and not hits) else 0


async def _evaluate(expected: dict, base: str, src_name: str, line: str,
                    json_out: bool = False, mode: str = "local_lab") -> dict:
    """对**一个目标**跑一轮评测并返回统计（OOB 监听器生命周期由调用方管理）。

    多目标（多个外部清单）复用它：每个目标独立算 P/R/F1，最后汇总——
    因为不同站点的真值表不同，混在一起算会掩盖"某个站点整体不可达/整体漏报"。
    """
    sys.path.insert(0, str(ROOT / "src"))
    from vulnclaw.core.attack_surface import spec_from_url
    from vulnclaw.core.vulnspec import BUILTIN_SPECS, SpecRunner

    _install_http_error_recorder()
    _FAIL_REASONS.clear()
    runner = SpecRunner()
    t0 = time.time()

    tp, fn, na, ep_err = [], [], [], []
    # 标签漏登记清单：既不在 _ALIAS 也不在 _KNOWN_UNCOVERED ⇒ 这是**评测器自身的口径 bug**
    # （标签没接上 → 端点被判 NA → 从 Recall 分母里悄悄消失）。必须显式报出来，
    # 否则"漏映射"会被自动美化成"功能缺口"，Recall 越测越高却没人发现。
    unregistered: "collections.Counter" = collections.Counter()
    unknown_ep = []
    # 严重级欠判：真值要求 min_severity=X，但判定命中结论的严重级低于 X。
    # 旧口径完全不消费 min_severity（manifest/lab 里声明了却没人读）⇒ 判据把
    # Critical 判成 Low 也能拿满 TP，Recall 数字虚高。这里只**记录并告警**，
    # 不直接改判 TP（避免与其它代理正在改的判据抢口径）。
    sev_shortfall = []
    tier_stat = collections.defaultdict(lambda: {"tp": 0, "fn": 0, "na": 0, "err": 0})
    for ep, spec_meta in expected["endpoints"].items():
        tier = str(spec_meta.get("tier") or "base")
        url = base.rstrip("/") + ep
        if line != "engine":
            for _u in _specs_for_unresolved(spec_meta.get("expect") or []):
                unregistered[_u] += 1
                unknown_ep.append((ep, _u))
        if line == "engine":
            labels = _engines_for(spec_meta.get("expect") or [])
            specs = None
        else:
            specs = _specs_for(spec_meta.get("expect") or [], BUILTIN_SPECS)
            labels = [s.id for s in specs]
        if not labels:
            na.append(ep)
            tier_stat[tier]["na"] += 1
            continue
        _reset_http_gates()
        _err0 = getattr(runner, "request_errors", 0)
        hit_sev = ""
        try:
            if line == "engine":
                hit, _ev_note = await _engine_any_hit(ep, labels, base=base)
                detail = "引擎: " + ",".join(p.rsplit(".", 1)[-1] for p in labels)
                if _ev_note:
                    detail += " | " + _ev_note
            else:
                out = await runner.run(spec_from_url(url, "GET"), specs=specs)
                hit = bool(out)
                if out:
                    hit_sev = str(out[0].get("severity") or "")
                    detail = (out[0].get("evidence") or "")[:60]
                else:
                    detail = ""
        except Exception as exc:  # noqa: BLE001
            _log(f"  {ep} 执行异常: {exc}")
            hit, detail = False, ""
        # 该端点**自身探测期间**有请求失败 → "未命中"不可信：单列 ERROR，
        # 既不算 TP 也不算 FN（把网络故障伪装成漏报/干净，是最危险的自欺）。
        if getattr(runner, "request_errors", 0) > _err0 and not hit:
            ep_err.append(ep)
            tier_stat[tier]["err"] += 1
            continue
        if hit:
            tp.append((ep, labels[0], detail))
            tier_stat[tier]["tp"] += 1
            # 严重级欠判核查：真值声明了 min_severity，命中结论的级别低于它 ⇒ 判据把
            # 洞"判轻了"。这在旧口径下完全不扣分（TP 照记），属于最隐蔽的虚高通道。
            if line != "engine":
                _need = _severity_rank(spec_meta.get("min_severity"))
                _got = _severity_rank(hit_sev)
                if _need >= 0 and 0 <= _got < _need:
                    sev_shortfall.append({"endpoint": ep, "required": spec_meta.get("min_severity"),
                                          "got": hit_sev})
        else:
            fn.append((ep, labels))
            tier_stat[tier]["fn"] += 1

    # 负样本：全部声明打过去，任一命中即误报
    fp = []
    _neg_skipped = 0
    # 带 header_absent 标记但**未在豁免白名单登记**的声明 id（口径漏登记 → 必须暴露）
    _neg_unlisted = set()
    for neg_path, _desc in (expected.get("negatives") or {}).items():
        neg_url = base.rstrip("/") + neg_path
        for d in BUILTIN_SPECS:
            # 豁免理由：靶场确实缺安全头 ⇒ 命中属实（真实 FP 是"端点没这个洞却报了"）。
            # 但豁免必须是**显式 id 白名单**，不能是"凡 header_absent 一律跳过"——
            # 后者会随判据增长自动扩口，把新增 header_absent 型声明的真实 FP 也吞掉。
            if str(getattr(d, "id", "")).lower() in _NEG_SKIP_HEADER_ABSENT_IDS:
                _neg_skipped += 1
                continue
            if getattr(d.detect, "header_absent", False):
                # 走到这里 = 有 header_absent 标记但**未在白名单登记** ⇒ 口径漏登记，
                # 必须暴露（否则新增的 header_absent 声明会静默退出 FP 判定）
                _neg_unlisted.add(str(getattr(d, "id", "")))
            try:
                got = await runner.run(spec_from_url(neg_url, "GET"), specs=[d])
            except Exception:  # noqa: BLE001 - 评测容错：单轮采样异常按未命中处理，不影响汇总
                got = []
            if got:
                fp.append((neg_path, d.id))

    # 请求层失败计数：失败请求**不等于**目标干净。全失败还报 0 命中 = 最危险的假结论。
    req_err = getattr(runner, "request_errors", 0)

    elapsed = time.time() - t0
    denom_r = len(tp) + len(fn)
    recall = len(tp) / denom_r if denom_r else 0.0
    # NA 口径（2026-10-30 修）：NA 端点既不进 TP 也不进 FN，旧口径下 denom_r = tp+fn
    # ⇒ **NA 越多，Recall 分母越小，Recall 反而越高**，且完全无告警。
    # 现在同时给出**全量口径** coverage：以全部真值端点为分母，NA 计为未检出。
    # 这不是要把 NA 当 FN 扣分（功能缺口 ≠ 漏报），而是让"分母被悄悄缩小"这件事
    # 在数字上无处可藏：recall（覆盖口径）与 coverage（全量口径）并列报出，
    # 两者差距就是 NA 造成的虚高幅度。
    denom_all = len(tp) + len(fn) + len(na)
    coverage = len(tp) / denom_all if denom_all else 0.0
    precision = len(tp) / (len(tp) + len(fp)) if (len(tp) + len(fp)) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    f1_all = (2 * precision * coverage / (precision + coverage)) if (precision + coverage) else 0.0
    total_ep = len(expected["endpoints"])

    _line_name = "引擎线（老范式）" if line == "engine" else "声明线（新范式）"
    stats = {
        "mode": mode, "source": src_name, "line": line, "target": base,
        "elapsed": round(elapsed, 1), "total_endpoints": total_ep,
        "tp": len(tp), "fn": len(fn), "na": len(na), "fp": len(fp), "err": len(ep_err),
        "recall": round(recall, 4), "precision": round(precision, 4), "f1": round(f1, 4),
        # NA 显式暴露三件套：全量口径覆盖率 / 被 NA 抹掉的分母 / 虚高幅度
        "coverage": round(coverage, 4),
        "f1_all": round(f1_all, 4),
        "na_rate": round(len(na) / total_ep, 4) if total_ep else 0.0,
        "recall_inflation": round(recall - coverage, 4),
        # 评测器自身口径健康度（非检出能力）
        "unregistered_labels": dict(unregistered),
        "unregistered_label_endpoints": [{"endpoint": e, "label": u} for e, u in unknown_ep],
        "severity_shortfall": sev_shortfall,
        "neg_skipped_header_absent": sorted(_neg_unlisted),
        "na_detail": na, "request_errors": req_err, "probe_error_endpoints": ep_err,
        "tp_endpoints": [e for e, _l, _d in tp],
        "tp_detail": [{"endpoint": e, "label": l, "evidence": d} for e, l, d in tp],
        "fn_detail": [{"endpoint": e, "specs": i} for e, i in fn],
        "fp_detail": [{"endpoint": e, "spec": s} for e, s in fp],
    }
    if json_out:
        return stats
    print("\n" + "=" * 64)
    print(f"  秒级 P/R/F1 评测（{_line_name}，来源 {src_name}，耗时 {elapsed:.1f}s）")
    print("=" * 64)
    print(f"  真值端点 {total_ep}  |  TP {len(tp)}  FN {len(fn)}  NA(无声明覆盖) {len(na)}"
          f"  FP {len(fp)}  ERR(探测失败) {len(ep_err)}")
    # 口径提示：分母为 0 有两种完全不同的原因，必须分开报，否则会误导
    # （"正样本全部探测失败" ≠ "本目标没有正样本"；前者是**数据无效**）。
    if denom_r:
        print(f"  ★ 检出率 Recall    = {recall*100:6.1f}%   ({len(tp)}/{denom_r} 有声明覆盖的端点)"
              f"   ← 覆盖口径（NA 已剔出分母）")
        print(f"  ★ 全量覆盖率 Cover = {coverage*100:6.1f}%   ({len(tp)}/{denom_all} 全部真值端点，NA 计未检出)")
        if len(na):
            print(f"     ⚠️ 覆盖口径比全量口径高 {(recall - coverage)*100:.1f} 个百分点 "
                  f"（{len(na)} 个端点被判 NA 后**从分母里消失**）—— 引用 Recall 时必须连带 Coverage")
    elif ep_err and total_ep:
        print("  ★ 检出率 Recall    =    N/A   （正样本全部探测失败 → **本轮数据无效**）")
    else:
        print("  ★ 检出率 Recall    =    N/A   （本目标无正样本）")
    if (len(tp) + len(fp)):
        print(f"  ★ 精确率 Precision = {precision*100:6.1f}%   (TP {len(tp)} / (TP+FP {len(tp)+len(fp)}))")
    else:
        print("  ★ 精确率 Precision =    N/A   （无可判定样本）")
    print(f"  ★ F1               = {f1*100:6.1f}%")
    if total_ep == 0:
        print("  · 注意：本目标**没有正样本**（只放负样本）→ 只验证误报，不参与 Recall")
    # 分组：基础 vs 难样本（难样本是标尺的区分度来源，基础 100% 并不说明问题）
    for _tier in ("base", "hard"):
        _st = tier_stat.get(_tier)
        if not _st:
            continue
        _d = _st["tp"] + _st["fn"]
        _r = (_st["tp"] / _d * 100) if _d else 0.0
        _label = {"base": "基础样本", "hard": "难样本  "}.get(_tier, _tier)
        print(f"  · {_label}: TP {_st['tp']} / FN {_st['fn']} / NA {_st['na']}"
              + (f" / ERR {_st['err']}" if _st.get("err") else "")
              + f"  → Recall {_r:5.1f}%")
    if fn:
        print("\n  漏报 FN（有声明却没命中，优先查）:")
        for ep, ids in fn:
            print(f"    - {ep}  可用声明: {ids}")
    if fp:
        print("\n  误报 FP（负样本被命中）:")
        for ep, sid in fp:
            print(f"    - {ep}  by {sid}")
    if na:
        print("\n  ⚠️ NA 覆盖缺口（无声明可覆盖 —— 功能缺口，但**已从 Recall 分母中剔除**）:")
        for ep in na:
            print(f"    - {ep}")
        print(f"    共 {len(na)} 个端点（占真值 {len(na)/total_ep*100:.1f}%）"
              f" ⇒ 只报 Recall 会把这部分缺口藏起来，请以 Coverage 为准")
    # 评测器自身口径健康度告警：这些都不是"检出能力"问题，而是**数字可信度**问题
    if unregistered:
        print("\n  ❌ 评测器口径 bug：以下真值标签**既未登记映射、也未登记为已知缺口**")
        print("     （等价于漏映射 → 端点被判 NA → Recall 分母悄悄变小）:")
        for _lb, _n in unregistered.most_common():
            print(f"    - {_lb}（{_n} 个端点）")
        print("     修法：在 scripts/eval_prf.py 的 _ALIAS 补映射，或加入 _KNOWN_UNCOVERED 并写明理由")
    if sev_shortfall:
        print(f"\n  ⚠️ 严重级欠判 {len(sev_shortfall)} 处（命中结论的严重级低于真值 min_severity）:")
        for _s in sev_shortfall[:10]:
            print(f"    - {_s['endpoint']}  要求 {_s['required']} / 实判 {_s['got'] or '(空)'}")
    if _neg_unlisted:
        print(f"\n  ❌ 负样本 FP 判定漏登记：以下 header_absent 声明未登记豁免却会被跳过 → "
              f"真实 FP 被吞: {sorted(_neg_unlisted)}")
    if ep_err:
        print("\n  ERR 探测失败端点（有请求失败 → 结论不可信，单列不冒充干净/漏报）:")
        for ep in ep_err:
            print(f"    - {ep}")
    if req_err:
        print(f"\n  ⚠️ 请求失败共 {req_err} 次（网络/代理/DNS）：失败请求不等于目标干净"
              f"（检查 PROXY 或加 --no-proxy）")
        if _FAIL_REASONS:
            print("     失败原因分类（区分「闸门短路」与「真异常/超时」）：")
            for _r, _n in _FAIL_REASONS.most_common(6):
                print(f"       {_n:>5}  {_r}")
    print("=" * 64)
    return stats


async def _main(no_lab: bool, line: str = "spec", target: str = "",
                manifests=None, json_out: bool = False,
                authorized: bool = False, no_proxy: bool = False,
                repeat: int = 1, min_f1: float = None,
                min_recall: float = None, lab: str = None) -> int:
    """评测入口：真实目标(单) / 自建靶机 / 一个或多个外部测试集清单。"""
    if no_proxy:
        _disable_proxy()
    # 去重是生产端省流量优化，但会把"重复探针"伪装成"没拿到响应"⇒ 评测必须关掉。
    _disable_http_dedup()
    if target:
        return await _run_live(target, line=line, json_out=json_out, authorized=authorized)

    jobs = []          # (expected, base, src_name, mode)
    unavailable = []   # 不可用目标：跳过而非中止（否则一个站点挂掉会拖垮整轮外部评测）
    if manifests:
        for m in manifests:
            expected = _load_manifest(m)
            base = str(expected["target"])
            src_name = f"外部清单 {Path(m).name}"
            if not _is_loopback_or_local(base):
                if not authorized:
                    print(f"[eval] 拒绝执行（{src_name}）：目标是外网地址，"
                          f"需显式 --authorized 声明已获授权。")
                    return 3
                # 每个外部目标都独立预检：某个站点挂了不能拖累其它站点，更不能产出假数字
                ok, detail = await _preflight(base)
                if not ok:
                    print(f"[eval] ⚠️ 目标不可用 → **跳过**该测试集"
                          f"（不产出任何 0 命中的结论，也不计入分母）: {base}\n"
                          f"       原因: {detail}")
                    unavailable.append((src_name, base, detail))
                    continue
                _log(f"外部测试集: {src_name} → {base}（预检 {detail}）")
            else:
                _log(f"外部测试集（本地目标）: {src_name} → {base}")
            jobs.append((expected, base, src_name, "manifest"))
    else:
        if lab and lab != "local":
            # 自建靶场多选（2026-10-31）：--lab hard|mega|mega-logic|meta
            expected = _load_lab_expected(lab)
            if expected is None:
                print(f"[eval] 未知 --lab: {lab}（可选: {', '.join(_LAB_REGISTRY)}）")
                return 3
            base = str(expected.get("target") or _LAB_REGISTRY[lab][0])
            if not no_lab and not _ensure_lab_generic(lab):
                _log(f"靶机不可用: {lab}")
                return 2
            jobs.append((expected, base, f"{lab}(自建)", "lab"))
        else:
            if not no_lab and not _ensure_lab():
                _log("靶机不可用")
                return 2
            jobs.append((_load_expected(), DEFAULT_TARGET, "local_lab(自建)", "local_lab"))

    if not jobs:
        print("[eval] 所有外部目标都不可用 → 本轮无有效数据（不做任何 0 命中的推断）")
        return 2

    repeats = max(1, int(repeat or 1))
    runs = []
    for _i in range(repeats):
        if repeats > 1:
            # 每轮重置跨轮共享的可变状态：SpecRunner 默认 session=None，async_get 在
            # utils.py:546 落到共享 aiohttp 会话 `_SHARED_SESSION`；进程不关它，连接复用 /
            # 默认头(cookie)污染 / 代理池漂移会跨轮残留，导致"同进程重复跑同目标结果不一致"
            # （2026-09-18 实测 httpbin CORS 端点 6 轮里 1 轮判不出）。每轮重建即消除整类非确定性。
            await _reset_runtime_state_between_rounds()
            _log(f"—— 第 {_i + 1}/{repeats} 轮 ——")
        one = []
        for expected, base, src_name, mode in jobs:
            # 带外回连（OOB）本地闭环：只有本机/私网目标能回连到我们的监听器
            _oob, _oob_hits = _start_local_oob(base)
            try:
                one.append(await _evaluate(expected, base, src_name, line, json_out, mode))
            finally:
                _stop_local_oob(_oob, _oob_hits)
        runs.append(one)
    results = runs[-1]

    def _agg(rs):
        a = {
            "targets": len(rs),
            "total_endpoints": sum(r["total_endpoints"] for r in rs),
            "tp": sum(r["tp"] for r in rs),
            "fn": sum(r["fn"] for r in rs),
            "na": sum(r["na"] for r in rs),
            "fp": sum(r["fp"] for r in rs),
            "err": sum(r["err"] for r in rs),
            # 口径健康度：跨目标累加，任何一项非零都说明**数字本身**有问题
            "unregistered_labels": sum(len(r.get("unregistered_labels") or {}) for r in rs),
            "severity_shortfall": sum(len(r.get("severity_shortfall") or []) for r in rs),
            "neg_undeclared_skip": sum(len(r.get("neg_skipped_header_absent") or []) for r in rs),
        }
        d = a["tp"] + a["fn"]
        p = a["tp"] + a["fp"]
        a["recall"] = round(a["tp"] / d, 4) if d else None
        a["precision"] = round(a["tp"] / p, 4) if p else None
        a["f1"] = (round(2 * a["recall"] * a["precision"]
                        / (a["recall"] + a["precision"]), 4)
                   if a["recall"] and a["precision"] else None)
        # 全量口径：NA 计为未检出（分母 = 全部真值端点），与覆盖口径并列报出。
        # 这是 NA 口径修正的核心 —— 不让 NA 端点从分母里悄悄消失。
        _da = a["tp"] + a["fn"] + a["na"]
        a["coverage"] = round(a["tp"] / _da, 4) if _da else None
        a["f1_all"] = (round(2 * a["coverage"] * a["precision"]
                            / (a["coverage"] + a["precision"]), 4)
                       if a["coverage"] and a["precision"] else None)
        a["na_rate"] = round(a["na"] / a["total_endpoints"], 4) if a["total_endpoints"] else 0.0
        # 有效性判据：有端点探测失败 → 该轮数字不可信（不是"检出变差"，是**没测成**）
        a["valid"] = a["err"] == 0
        # 口径有效性：口径自身有 bug（漏映射/漏登记）⇒ 数字不可信，逐项暴露以便定位
        a["honest"] = (a["unregistered_labels"] == 0
                       and a["neg_undeclared_skip"] == 0)
        return a

    per_run = [_agg(rs) for rs in runs]
    agg = per_run[-1]

    # 稳定性：同一 (来源, 端点) 在不同轮次里结论是否一致
    flaky = {}
    for rs in runs:
        for r in rs:
            src = r["source"]
            for kind in ("tp", "fn", "na", "err"):
                key = "tp_endpoints" if kind == "tp" else ("fn_detail" if kind == "fn"
                                                           else ("na_detail" if kind == "na"
                                                                 else "probe_error_endpoints"))
                for item in r.get(key) or []:
                    ep = item.get("endpoint") if isinstance(item, dict) else item
                    flaky.setdefault((src, ep), set()).add(kind)
    unstable = {k: v for k, v in flaky.items() if len(v) > 1}

    if json_out:
        print(json.dumps({"repeat": repeats, "per_run": per_run, "aggregate": agg,
                          "unavailable_targets": [{"source": n, "target": b, "reason": d}
                                                  for n, b, d in unavailable],
                          "unstable_endpoints": [{"source": k[0], "endpoint": k[1],
                                                  "outcomes": sorted(v)}
                                                 for k, v in unstable.items()],
                          "results": results}, ensure_ascii=False, indent=2))
    elif repeats > 1 or len(results) > 1:
        print("\n" + "=" * 64)
        print(f"  汇总（{agg['targets']} 个目标 × {repeats} 轮，与自建靶场同口径）")
        print("=" * 64)
        print(f"  真值端点 {agg['total_endpoints']}  |  TP {agg['tp']}  FN {agg['fn']}"
              f"  NA {agg['na']}  FP {agg['fp']}  ERR {agg['err']}")
        if repeats > 1:
            print("  逐轮：", "  ".join(
                f"#{i+1} TP{a['tp']}/FN{a['fn']}/FP{a['fp']}/ERR{a['err']}"
                f" R={'-' if a['recall'] is None else format(a['recall']*100, '.0f') + '%'}"
                f" P={'-' if a['precision'] is None else format(a['precision']*100, '.0f') + '%'}"
                + ("" if a["valid"] else "⚠️无效")
                for i, a in enumerate(per_run)))
            _invalid = [i + 1 for i, a in enumerate(per_run) if not a["valid"]]
            if _invalid:
                print(f"  ⚠️ 无效轮次 {_invalid}：端点探测失败 → 该轮数字不可信，"
                      f"不要当成\"检出变差\"，应重跑该轮")
            if unstable:
                print(f"  ⚠️ 不稳定端点 {len(unstable)} 个（轮次间结论不一致，这才是真正的隐患）:")
                for k, v in unstable.items():
                    print(f"    - {k[0]} {k[1]}  → {sorted(v)}")
            else:
                print(f"  ✅ 稳定性：{repeats} 轮结论完全一致（无端点结果翻转）")
        else:
            print(f"  ★ 检出率 Recall    = {agg['recall']*100:6.1f}%"
                  f"  ← 覆盖口径（NA {agg['na']} 个已剔出分母）")
            print(f"  ★ 全量覆盖率 Cover = {agg['coverage']*100:6.1f}%"
                  f"  ← 全部 {agg['total_endpoints']} 个真值端点为分母（NA 计未检出）")
            print(f"  ★ 精确率 Precision = {agg['precision']*100:6.1f}%")
            if agg["na"]:
                print(f"  ⚠️  Recall 比 Coverage 高 "
                      f"{(agg['recall'] - agg['coverage'])*100:.1f} 个百分点"
                      f"（{agg['na']} 个 NA 端点从分母中消失，占真值 "
                      f"{agg['na_rate']*100:.1f}%）—— 对外引用必须带 Coverage")
            if not agg["honest"]:
                print(f"  ❌ 口径不诚实：漏映射标签 {agg['unregistered_labels']} 个 / "
                      f"负样本漏登记豁免 {agg['neg_undeclared_skip']} 个"
                      f" ⇒ 本轮 P/R/F1 数字不可信（先修口径再看数字）")
            if agg["severity_shortfall"]:
                print(f"  ⚠️  严重级欠判 {agg['severity_shortfall']} 处"
                      f"（命中结论级别低于真值 min_severity，Recall 不扣分但质量不达标）")
        if unavailable:
            print(f"\n  ⚠️ 不可用目标 {len(unavailable)} 个（**未测**，不计入分母；不是 0 命中）:")
            for _n, _b, _d in unavailable:
                print(f"    - {_n} → {_b}（{_d}）")
        print("=" * 64)
    ok = (all(not a["fn"] and not a["fp"] and not a["err"] for a in per_run)
          and not unstable and not unavailable
          # 口径不诚实 = 数字不可信：即使全绿也不许算通过（否则漏映射会被自动美化）
          and all(a["honest"] for a in per_run))
    # 可选阈值门禁（CI 用）：给定时按 F1/Recall 数值判定——允许"已知缺口"存在
    # （如 DOM XSS 需浏览器渲染 oracle），但拦大幅回归；未给定时沿用"全清"严格口径。
    # 注意：不稳定端点/不可用目标/探测失败/口径不诚实，在两种口径下都一律拦截。
    if min_f1 is not None or min_recall is not None:
        if unstable or unavailable or any(not a["valid"] for a in per_run):
            print("[eval] ❌ 存在不稳定端点/不可用目标/探测失败 → 结果不可信，门禁不通过")
            return 1
        if any(not a["honest"] for a in per_run):
            print("[eval] ❌ 评测器口径不诚实（漏映射/漏登记豁免）→ P/R/F1 不可信，门禁不通过")
            return 1
        if min_f1 is not None and (agg.get("f1") is None or agg["f1"] < min_f1):
            print(f"[eval] ❌ F1 门禁未过: {agg.get('f1')} < {min_f1}")
            return 1
        if min_recall is not None and (agg.get("recall") is None or agg["recall"] < min_recall):
            print(f"[eval] ❌ Recall 门禁未过: {agg.get('recall')} < {min_recall}")
            return 1
        print(f"[eval] ✅ 阈值门禁通过: F1={agg.get('f1')} Recall={agg.get('recall')}"
              f"（FN={agg.get('fn')} FP={agg.get('fp')}，允许已知缺口）")
        return 0
    return 0 if ok else 1


if __name__ == "__main__":
    logging.disable(logging.INFO)  # 仅 CLI 直跑抑制 vulnclaw 导入期 INFO 噪音
    for _s in (sys.stdout, sys.stderr):
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-lab", action="store_true", help="靶机已在跑，跳过拉起")
    ap.add_argument("--lab", default=None,
                    choices=("local", "hard", "mega", "mega-logic", "meta"),
                    help="自建靶场多选（默认 local=8090 local_lab；hard=8091；"
                         "mega=8092 主线；mega-logic=8092 逻辑差分线；meta=8791）。"
                         "真值直读对应脚本内 EXPECTED_FINDINGS/LOGIC_BASELINE")
    ap.add_argument("--line", choices=("spec", "engine"), default="spec",
                    help="spec=声明线（默认，快）; engine=引擎线（老范式，慢一些）")
    ap.add_argument("--manifest", dest="manifests", action="append",
                    help="外部测试集（端点级真值清单 .json/.yaml）：可重复给出多个，跑别人的靶场/数据集，"
                         "与自建靶场同口径算 P/R/F1（多个则各自计分并汇总）")
    ap.add_argument("--target", default="",
                    help="对任意真实目标跑检测（无真值表 → 只列命中，用于验证真实误报）")
    ap.add_argument("--json", dest="json_out", action="store_true",
                    help="以 JSON 输出结果（便于 CI / 真实目标结果留档）")
    ap.add_argument("--authorized", action="store_true",
                    help="声明已获目标方授权（扫描非回环/私网目标时必须显式给出，否则拒绝执行）")
    ap.add_argument("--no-proxy", dest="no_proxy", action="store_true",
                    help="本次进程关闭 settings.proxy/代理池（.env 里配了未启动的 Burp 代理时用）")
    ap.add_argument("--repeat", type=int, default=1,
                    help="重复轮数（默认 1）。>1 时逐轮对照并列出**不稳定端点**——"
                         "单轮结果在远程目标上不可信（网络抖动/超时会让结论翻转）")
    ap.add_argument("--min-f1", dest="min_f1", type=float, default=None,
                    help="F1 门禁阈值（CI 用）：给定后按阈值判定（允许已知缺口存在），"
                         "未给定时沿用'零 FN+零 FP'的严格全清口径")
    ap.add_argument("--min-recall", dest="min_recall", type=float, default=None,
                    help="Recall 门禁阈值（CI 用），与 --min-f1 可并用")
    _args = ap.parse_args()
    raise SystemExit(asyncio.run(_main(_args.no_lab, _args.line, _args.target,
                                       _args.manifests, _args.json_out, _args.authorized,
                                       _args.no_proxy, _args.repeat, _args.min_f1,
                                       _args.min_recall, _args.lab)))
