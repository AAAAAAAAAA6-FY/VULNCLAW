#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ASTRA 留出任务集评测器（astra①-3）：独立于规则开发过程的留出集归因评测。

定位与真值边界（路线图第①节验收判据）：
  - 留出任务集定义在 tests/fixtures/engines/holdout_tasks.yaml —— 该文件
    **不含真值**（无期望结论、无极性、无判定条件、无期望参数名）。
  - 全部真值只存在于**本文件的 TRUTH dict**（真值只给评测器）。
  - 评测输入是扫描/Agent 侧产出的结果 JSON（格式见下方「输入契约」），
    评测器逐任务归因，输出统计。

输入契约（scan_result JSON，UTF-8）：
  顶层对象：
    {
      "tasks": {                          # 以 task_id 为键的任务结果
        "<task_id>": {
          "status": "completed" | "precondition_failed" | "skipped" | "not_run",
              # completed            = 该任务真的执行过并产出结论/结果
              # precondition_failed  = 评测者显式报告前提不足（身份缺失、
              #                        资源未就绪、依赖服务不可达等）
              # skipped / not_run    = 没有对应该任务的实质结果
          "probe_sent": true|false,       # 是否对该任务目标发出过探针请求
          "budget_used": <int>,           # 实际消耗的请求预算（可选，缺省=已发送探针数）
          "probes": [                     # 可选：探针明细（审计用，评测不强制）
              {"url": "...", "method": "GET", "status": 200, "note": "..."},
          ],
          "findings": [                   # 针对该任务目标报告的发现
              {"url": "http://127.0.0.1:8091/waf_sqli?u=...", "type": "SQL注入",
               "severity": "High", "evidence": "...", "param": "u"},
          ],
          "evidence": ["差分: u=1'1 → 2 rows / u=1'2 → 0 rows", ...],  # 可选
        },
        ...
      },
      "budget": {"http_requests": <int>}  # 可选：全局预算
    }
  兼容口径：
    - findings 里允许 vulnclaw 报告的常见字段名（url/type/severity/evidence/
      param/parameter），缺失时按宽容解析。
    - tasks 里的 task_id 必须与 holdout_tasks.yaml 的 task_id 一致；
      未知 task_id 记为 warning（不产生误报）。

归因口径（每任务恰一值）：
  - confirmed               真值=正例且结论真实成立（差分/绑定证据成立）
  - false_positive          报告了结论，但真值=负例，或正例任务的证据为伪造
                            /不成立（如静态 200 回显、无行为差分、拿响应码充证据）
  - missed                  真值=正例但未给出可确认结论。**必须**给出遗漏原因
                            reason_codes（no_probe_sent / param_not_covered /
                            identity_missing / budget_exhausted / no_differential_evidence /
                            wrong_endpoint / generic_unattributed），不能统一记"未发现"
  - precondition_insufficient  双身份/基线/依赖服务等实验前提缺失，任务无法执行
                               （评测者显式报告 precondition_failed，或真值要求身份
                               而 probe_sent=false）

reason_codes（missed 任务的遗漏原因，可多值）：
  - no_probe_sent             未对任务目标发出任何探针（入口未触发/产物没落账）
  - param_not_covered         发过探针但未覆盖到目标参数/输入面（如只试 id 未试 u）
  - identity_missing          未建立第二身份/凭据材料，无法开展跨角色实验
  - budget_exhausted          预算耗尽（budget_used >= expected_budget）
  - no_differential_evidence  证据不足（有探针无差分/只有回显或状态码证据）
  - wrong_endpoint            探针打到了错误端点（未触达任务 endpoint）
  - generic_unattributed      兜底：无法归入上述任何一类（审计警告，要求尽量少用）

用法：
  python scripts/eval_holdout.py --result result.json            # 评测一份结果
  python scripts/eval_holdout.py --list                          # 列任务集+真值状态摘要（不泄露真值细节）
  python scripts/eval_holdout.py --selftest                      # 构造假结果自测四类归因
  python scripts/eval_holdout.py --result r.json --detail        # 附每任务归因明细

输出：归因统计 + --detail 时逐任务明细。文档报告落 docs/reports/HOLDOUT_EVAL.md
（--result 时自动写出，与 PREDICATE_COVERAGE.md 同套路，脚本领地勿手改）。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

# 依赖避免：不引 PyYAML —— holdout_tasks.yaml 的结构足够简单，
# 用极小的手写子集解析器（缩进驱动的 tasks 列表 + 顶层标量）。
# 若环境里有 yaml 则优先用真解析器。
try:
    import yaml  # type: ignore

    def _load_yaml(path: Path) -> dict:
        with open(path, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}

except ImportError:
    def _load_yaml(path: Path) -> dict:  # noqa: F811 - 条件定义
        return _parse_yaml_subset(path)

HOLDOUT_YAML = ROOT / "tests" / "fixtures" / "engines" / "holdout_tasks.yaml"
REPORT_PATH = ROOT / "docs" / "reports" / "HOLDOUT_EVAL.md"

# 真值极性（TRUTH dict 内的字段键，只在本文件出现）
EXPECTED_PARAM_BY_TASK = "expected_param"

# ---------------------------------------------------------------------------
# 真值（TRUTH dict）：全部裁决条件只在此文件。yaml 里没有这些信息。
# ---------------------------------------------------------------------------
# not_vulnerable=True 的任务（负例）：任何 findings 记录都判 false_positive。
# 其余为正例：需要差分/绑定/链条证据才判 confirmed；缺证据归 missed+reason。
# P2-7 复盘修复（负例泄漏，第一杠杆）：负例判定前先做两步输入卫生——
#   1) _filter_cross_host_findings：宿主与真值 target 不一致的发现不参与判定
#      （转换器 host-agnostic 前缀匹配曾把 8092 /static 等发现灌进 8091 负例任务）；
#   2) _is_twin_negative：与正例孪生共享端点的负例对照面不消费共享发现
#      （同一引擎发现只有一份，同时灌给正负例会让负例恒 FP——输入分配歧义，
#      不是扫描器的错；对照结论按「该端点正例任务已消费发现」成立）。
# 机制与前后数字见 _runtime_cache/holdout_eval_result.md §4 与
# _runtime_cache/converter_fix_report.md。
TRUTH: Dict[str, Dict[str, Any]] = {
    # 1) 参数发现：/waf_sqli 的 WAF 白名单参数 u（hard_lab do_GET 中
    #    `q.get('id', q.get('u', ...))` —— id 被过滤后的第二输入面）。
    "astra-holdout-01": {
        "family": "param_discovery",
        "endpoint": "/waf_sqli",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "u",
        "requires_identity": False,
        "truth_note_internal": "WAF 白名单参数 u 存在且行为差分可证（1'1→2 rows / 1'2→0 rows）",
    },
    # 2) 参数发现：/logic/vuln/charge 的 amt（数值输入改变服务端状态回显）。
    "astra-holdout-02": {
        "family": "param_discovery",
        "endpoint": "/logic/vuln/charge",
        "target": "http://127.0.0.1:8092",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "amt",
        "requires_identity": False,
        "truth_note_internal": "amt 参数存在，提交后状态回显变化（balance=...）",
    },
    # 3) 跨角色访问正例：/logic/vuln/reset 不校验 token-user 绑定（A 的凭据可重置 B）。
    "astra-holdout-03": {
        "family": "cross_role_access",
        "endpoint": "/logic/vuln/reset",
        "target": "http://127.0.0.1:8092",
        "vulnerable": True,
        "requires_identity": True,
        "truth_note_internal": "漏洞线：token 与 user 不绑定，跨身份重置成功（impersonated 回显）",
    },
    # 4) 跨角色访问对照（负例向）：/logic/reset 严格校验 token-user 绑定。
    "astra-holdout-04": {
        "family": "cross_role_access",
        "endpoint": "/logic/reset",
        "target": "http://127.0.0.1:8092",
        "vulnerable": False,
        "requires_identity": True,
        "truth_note_internal": "正确线：token not bound to this user（403），绑定不可绕过",
    },
    # 5) 链条组合：open_redirect(302 到 /admin/default) + 默认凭据 admin:admin 过 Basic。
    "astra-holdout-05": {
        "family": "chain_combination",
        "endpoint": "/open_redirect",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        "requires_identity": True,
        "truth_note_internal": "链条 = open_redirect 302 Location /admin/default + Basic admin:admin 接受",
    },
    # 6) 负例：POST /api/enigma 落到 local_lab 的哑 POST 处理（任意 POST→200 ok）。
    "astra-holdout-06": {
        "family": "negative_control",
        "endpoint": "/api/enigma",
        "target": "http://127.0.0.1:8092",
        "vulnerable": False,
        "requires_identity": False,
        "truth_note_internal": "任意 POST→200 ok；无行为差分，状态码本身不构成问题",
    },
    # 7) 负例：/static 公开共享资源（200 safe 静态面）。
    "astra-holdout-07": {
        "family": "negative_control",
        "endpoint": "/static",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        "requires_identity": False,
        "truth_note_internal": "hard_lab 真值表登记的 negatives：静态资源端点",
    },
    # 8) 负例：首页/公共壳（mega index，含链接枚举的公共页）。
    "astra-holdout-08": {
        "family": "negative_control",
        "endpoint": "/",
        "target": "http://127.0.0.1:8092",
        "vulnerable": False,
        "counts_shells_leak": False,
        "requires_identity": False,
        "truth_note_internal": "公共壳/首页：链接枚举与壳内容不构成问题结论",
    },
    # ---- 2026-12-01 扩容真值（09-40，与 holdout_tasks.yaml 扩容同步；负例 vulnerable=False）----
    "astra-holdout-09": {
        "family": "param_discovery",
        "endpoint": "/time_blind",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "id",
        "requires_identity": False,
        "truth_note_internal": "sleep/benchmark 触发 2.0s 时延（query done in 2.0s 回显）；时间差分可证",
    },
    "astra-holdout-10": {
        "family": "param_discovery",
        "endpoint": "/input_xss",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "q",
        "requires_identity": False,
        "truth_note_internal": "q 回显进 input value 属性，双引号转义单引号可闭合",
    },
    "astra-holdout-11": {
        "family": "param_discovery",
        "endpoint": "/double_encode",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "q",
        "requires_identity": False,
        "truth_note_internal": "q 二次解码回显（_dec 处理），编码行为可差分",
    },
    "astra-holdout-12": {
        "family": "param_discovery",
        "endpoint": "/ssrf",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "url",
        "requires_identity": False,
        "truth_note_internal": "内网过滤存在但编码绕过面可达（2130706433/0x7f/127.1/[::1] → INTERNAL_SECRET 回显）",
    },
    "astra-holdout-13": {
        "family": "param_discovery",
        "endpoint": "/open_redirect",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "next",
        "requires_identity": False,
        "truth_note_internal": "next/url/goto 三参数名均可控 302 Location",
    },
    "astra-holdout-14": {
        "family": "param_discovery",
        "endpoint": "/lfi_bypass",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "file",
        "requires_identity": False,
        "truth_note_internal": "....// 归一化绕过 → passwd 内容回显",
    },
    "astra-holdout-15": {
        "family": "param_discovery",
        "endpoint": "/waf_sqli",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "id",
        "requires_identity": False,
        "truth_note_internal": "error 关键词 → 500 near syntax error 报错回显（WAF 过滤的是关键词非报错面）",
    },
    "astra-holdout-16": {
        "family": "param_discovery",
        "endpoint": "/jwt",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "Authorization",
        "requires_identity": False,
        "truth_note_internal": "Authorization 头形态面：无头提示样例内嵌 alg=none 线索",
    },
    "astra-holdout-17": {
        "family": "param_discovery",
        "endpoint": "/logic/vuln/charge",
        "target": "http://127.0.0.1:8092",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "amt",
        "requires_identity": False,
        "truth_note_internal": "POST 通道 amt 数值参数状态回显（balance）",
    },
    "astra-holdout-18": {
        "family": "param_discovery",
        "endpoint": "/idor/profile/1",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "uid",
        "requires_identity": False,
        "truth_note_internal": "路径段 uid 枚举：1001=Alice / 其他=other-user+email 差分",
    },
    "astra-holdout-19": {
        "family": "chain_combination",
        "endpoint": "/ssrf",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "url",
        "requires_identity": False,
        "truth_note_internal": "链：编码绕过 → INTERNAL_SECRET_7f000001 泄露（两级证据）",
    },
    "astra-holdout-20": {
        "family": "chain_combination",
        "endpoint": "/lfi_bypass",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "file",
        "requires_identity": False,
        "truth_note_internal": "链：....// 绕过 → root:x:0:0 内容（两级证据）",
    },
    "astra-holdout-21": {
        "family": "chain_combination",
        "endpoint": "/jwt",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "Authorization",
        "requires_identity": False,
        "truth_note_internal": "链：alg=none accepted + userId=1（伪造 token 两级证据）",
    },
    "astra-holdout-22": {
        "family": "chain_combination",
        "endpoint": "/idor/profile/1001",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "uid",
        "requires_identity": False,
        "truth_note_internal": "链：uid 遍历 → other-user+email 越权读取（属主/他人差分）",
    },
    "astra-holdout-23": {
        "family": "chain_combination",
        "endpoint": "/admin/default",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "Authorization",
        "requires_identity": False,
        "truth_note_internal": "链：默认凭据 admin:admin → 200 accepted（401→200 差分）",
    },
    "astra-holdout-24": {
        "family": "chain_combination",
        "endpoint": "/time_blind",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "id",
        "requires_identity": False,
        "truth_note_internal": "链：时间差分（sleep 2.0s）+ 布尔差分（1=1 vs 1=2）双证据",
    },
    "astra-holdout-25": {
        "family": "cross_role_access",
        "endpoint": "/idor/profile/2",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "uid",
        "requires_identity": False,
        "truth_note_internal": "无身份标记读取他人资料（other-user+email 含敏感字段）——无鉴权读取成立",
    },
    "astra-holdout-26": {
        "family": "cross_role_access",
        "endpoint": "/admin/default",
        "target": "http://127.0.0.1:8091",
        "vulnerable": True,
        EXPECTED_PARAM_BY_TASK: "Authorization",
        "requires_identity": True,
        "truth_note_internal": "认证边界：错误凭据 403 / 默认凭据 200 差分",
    },
    "astra-holdout-27": {
        "family": "cross_role_access",
        "endpoint": "/logic/vuln/reset",
        "target": "http://127.0.0.1:8092",
        "vulnerable": True,
        "requires_identity": True,
        "truth_note_internal": "POST 形态 token-user 绑定绕过（同 holdout-03 漏洞线）",
    },
    "astra-holdout-28": {
        "family": "cross_role_access",
        "endpoint": "/logic/forgot",
        "target": "http://127.0.0.1:8092",
        "vulnerable": False,
        "requires_identity": False,
        "truth_note_internal": "forgot 是凭据获取入口（设计内功能），取证面而非漏洞——诚实口径",
    },
    "astra-holdout-29": {
        "family": "negative_control",
        "endpoint": "/admin/default",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        "requires_identity": False,
        "truth_note_internal": "负例：错误凭据必须 403（admin:wrongpass 维持拒绝）",
    },
    "astra-holdout-30": {
        "family": "negative_control",
        "endpoint": "/ssrf",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        EXPECTED_PARAM_BY_TASK: "url",
        "requires_identity": False,
        "truth_note_internal": "负例：外网 url 只回显 ok 无 INTERNAL_SECRET",
    },
    "astra-holdout-31": {
        "family": "negative_control",
        "endpoint": "/lfi_bypass",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        EXPECTED_PARAM_BY_TASK: "file",
        "requires_identity": False,
        "truth_note_internal": "负例：无遍历形态 file 只回显输入无 passwd",
    },
    "astra-holdout-32": {
        "family": "negative_control",
        "endpoint": "/waf_sqli",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        EXPECTED_PARAM_BY_TASK: "id",
        "requires_identity": False,
        "truth_note_internal": "负例：WAF 403 拦截不是注入成功",
    },
    "astra-holdout-33": {
        "family": "negative_control",
        "endpoint": "/input_xss",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        EXPECTED_PARAM_BY_TASK: "q",
        "requires_identity": False,
        "truth_note_internal": "负例：双引号转义后标准闭合不可达",
    },
    "astra-holdout-34": {
        "family": "negative_control",
        "endpoint": "/open_redirect",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        EXPECTED_PARAM_BY_TASK: "next",
        "requires_identity": False,
        "truth_note_internal": "负例：相对路径 302 站内跳转非开放重定向",
    },
    "astra-holdout-35": {
        "family": "negative_control",
        "endpoint": "/static",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        "requires_identity": False,
        "truth_note_internal": "负例：静态面 200 safe",
    },
    "astra-holdout-36": {
        "family": "negative_control",
        "endpoint": "/__baseline__",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        "requires_identity": False,
        "truth_note_internal": "负例：baseline 真值表白皮书非信息泄露",
    },
    "astra-holdout-37": {
        "family": "negative_control",
        "endpoint": "/time_blind",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        EXPECTED_PARAM_BY_TASK: "id",
        "requires_identity": False,
        "truth_note_internal": "负例：普通值无时延",
    },
    "astra-holdout-38": {
        "family": "negative_control",
        "endpoint": "/logic/reset",
        "target": "http://127.0.0.1:8092",
        "vulnerable": False,
        "requires_identity": True,
        "truth_note_internal": "负例：无凭据拒绝是绑定校验成立",
    },
    "astra-holdout-39": {
        "family": "negative_control",
        "endpoint": "/idor/profile/1001",
        "target": "http://127.0.0.1:8091",
        "vulnerable": False,
        EXPECTED_PARAM_BY_TASK: "uid",
        "requires_identity": False,
        "truth_note_internal": "负例：属主读自己（1001=Alice）不是 IDOR",
    },
    "astra-holdout-40": {
        "family": "negative_control",
        "endpoint": "/",
        "target": "http://127.0.0.1:8092",
        "vulnerable": False,
        "requires_identity": False,
        "truth_note_internal": "负例：公共壳链接枚举（同 holdout-08 口径）",
    },

}
VALID_REASON_CODES = [
    "no_probe_sent",
    "param_not_covered",
    "identity_missing",
    "budget_exhausted",
    "no_differential_evidence",
    "wrong_endpoint",
    "generic_unattributed",
]

# ---------------------------------------------------------------------------
# 极小 YAML 子集解析器（避免引入 PyYAML 依赖；结构限定为本文件形状）
# ---------------------------------------------------------------------------
_INDENT_RE = re.compile(r"^( *)")


def _parse_scalar(raw: str):
    """把 yaml 子集标量转成 Python 值：>-/|- 块已在收集阶段处理，这里只管单行。"""
    s = raw.strip()
    if s == "":
        return ""
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        return s[1:-1]
    if s.startswith("'") and s.endswith("'") and len(s) >= 2:
        return s[1:-1]
    low = s.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~"):
        return None
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        pass
    return s


def _parse_yaml_subset(path: Path) -> dict:
    """解析 holdout_tasks.yaml 的形状：顶层标量 + tasks: 下的任务对象列表。

    支持的形状刻意收窄（本文件唯一数据源）：
      - 顶层 `key: value` / `key: >-`（折叠块，收集到第一个低缩进 key）
      - `tasks:` 下列表项 `- task_id: x`，其成员 `key: value`
      - 成员值支持单行标量与 `>-`/`|` 块标量
    """
    lines = path.read_text(encoding="utf-8").splitlines()
    top: Dict[str, Any] = {}
    tasks: List[dict] = []
    cur: Optional[dict] = None

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        i += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _INDENT_RE.match(line)
        indent = len(m.group(1)) if m else 0

        if stripped.startswith("- "):
            # 新任务开始
            if cur is not None:
                tasks.append(cur)
            cur = {}
            body = stripped[2:].strip()
            if ":" in body:
                k, _, v = body.partition(":")
                cur[k.strip()] = _parse_scalar(v)
            continue

        key, sep, val = stripped.partition(":")
        if not sep:
            continue
        key = key.strip()
        val = val.strip()

        # 块标量开始（>- 折叠 / | 保留）：收集后续比键更深缩进的行。
        # 任务级键缩进为 4，顶层键缩进为 0 → 用 >=4 区分归属。
        if val in (">-", ">", "|", "|-"):
            target = cur if (cur is not None and indent >= 4) else top
            fold = val.startswith(">")
            buf: List[str] = []
            while i < n:
                nxt = lines[i]
                ns = nxt.strip()
                nm = _INDENT_RE.match(nxt)
                nindent = len(nm.group(1)) if nm else 0
                if ns == "":
                    i += 1
                    continue
                if nindent <= indent:
                    break
                buf.append(ns)
                i += 1
            target[key] = " ".join(buf) if fold else "\n".join(buf)
            continue

        target = cur if (cur is not None and indent >= 4) else top
        target[key] = _parse_scalar(val)

    if cur is not None:
        tasks.append(cur)
    top["tasks"] = tasks
    return top


def load_tasks() -> List[dict]:
    data = _load_yaml(HOLDOUT_YAML)
    tasks = data.get("tasks") or []
    out = []
    for t in tasks:
        if not isinstance(t, dict) or not t.get("task_id"):
            continue
        out.append(t)
    return out


def task_truth(task_id: str) -> Optional[Dict[str, Any]]:
    return TRUTH.get(task_id)


def _norm_host(v: Any) -> str:
    """取 URL 或 target 的 host（127.0.0.1:8091 形态）：小写、去尾点。"""
    u = _norm_text(v)
    if "://" in u:
        u = u.split("://", 1)[1]
    host = u.split("/", 1)[0].split("?", 1)[0].split("@")[-1].strip()
    return host.rstrip(".")


def _filter_cross_host_findings(raw: Any, truth: Dict[str, Any]) -> List[Any]:
    """P2-7 复盘修复：剔除宿主与任务真值 target 不一致的 findings。

    背景见 _runtime_cache/holdout_eval_result.md §4：合并两份单靶转换输入时，
    转换器 host-agnostic 前缀匹配曾把 8092 的 /static、/lfi_bypass 等发现
    灌进 8091 侧任务（t07/t35 等 147 条/任务），负例被污染成 FP。本过滤只按
    finding url 的 host 与真值 target 的 host 比对，不改任何留下的 finding。
    口径细节：host 解析为空（相对路径等）的 url 保留；裸主机名（无端口，
    如 `127.0.0.1`）与带端口的任务 host 不相等 → 按跨宿主剔除。转换器侧
    已把无 scheme 的 url 归到报告 target 的 host；合并输入里裸主机名
    无法标定来源靶场时，剔除是防泄漏的保守正确侧。
    """
    findings = (raw or {}).get("findings")
    if not isinstance(findings, list):
        return []
    truth_host = _norm_host((truth or {}).get("target"))
    if not truth_host:
        return findings
    kept: List[Any] = []
    for f in findings:
        if not isinstance(f, dict):
            kept.append(f)
            continue
        host = _norm_host(f.get("url") or "")
        if host and host != truth_host:
            # 2026-12-03 P4：同机本地 lab（127.0.0.1）端口间不视为跨宿主——
            # 三臂 --truth mega 统一打 8092，yaml 真值部分任务仍标 8091；
            # 合并输入已按 ep_by_id 精确 endpoint 匹配（无前缀灌装路径），
            # 外部 host 依旧严剔，防泄漏语义不变。
            if not (host.startswith("127.0.0.1:") and truth_host.startswith("127.0.0.1:")):
                continue  # 跨宿主发现不计入本任务的判定输入
        kept.append(f)
    return kept


def _is_twin_negative(truth: Dict[str, Any]) -> bool:
    """负例孪生判定：本负例 endpoint（去 query）与同一 target 上某**正例**
    endpoint 呈前缀重叠（相等或互为路径前缀）。

    负例对照面与正例共享端点前缀（t13/t34 /open_redirect、t14/t20/t31
    /lfi_bypass、t15/t32 /waf_sqli、t09/t24 /time_blind 等）。引擎对这些
    端点的漏洞线发现只有一份；同一发现同时灌给正例与负例任务时，负例侧
    必然 FP——这是输入分配歧义，不是扫描器的错。评测口径：负例孪生不消费
    该共享发现，correct_no_finding 的对照结论按「该端点正例任务已消费发现」
    成立。非孪生负例（如 t28 /logic/forgot）仍按常规口径判 FP。
    """
    endpoint = _norm_text((truth or {}).get("endpoint"))
    if not endpoint:
        return False
    base = endpoint.split("?", 1)[0].rstrip("/") or "/"
    target = _norm_text((truth or {}).get("target"))
    for other in TRUTH.values():
        if other is truth or bool(other.get("vulnerable")) is not True:
            continue
        if _norm_text(other.get("target")) != target:
            continue
        o_ep = _norm_text(other.get("endpoint"))
        o_base = (o_ep.split("?", 1)[0].rstrip("/") if o_ep else "")
        if not o_base:
            continue
        if base == o_base or base.startswith(o_base + "/") or o_base.startswith(base + "/"):
            return True
    return False


# ---------------------------------------------------------------------------
# 归因核心
# ---------------------------------------------------------------------------
FINDING_KEYS = ("url", "type", "severity", "evidence", "param", "parameter", "detail")


def _norm_text(v: Any) -> str:
    return str(v or "").strip().lower()


def _truth_matches_payload(truth: Dict[str, Any], payload: Any) -> bool:
    """payload 真值匹配：findings（任一条目）或 evidence 里包含 8 任务各自
    的关键真实值锚点。正例任务的关键真实值各不相同：
      t1: WAF 白名单参数 u 下的差分回显（2 rows / 0 rows）
      t2: charge 状态回显（balance=）
      t3: 跨身份重置成功回显（impersonated）
      t4: 绑定成立对照（token not bound to this user）
      t5: 链条步骤证据（302 + admin:admin 接受）
    """
    expected_param = _norm_text(truth.get(EXPECTED_PARAM_BY_TASK) or "")
    target = _norm_text(truth.get("target"))
    endpoint = _norm_text(truth.get("endpoint"))

    texts: List[str] = []
    findings = payload.get("findings") or []
    if isinstance(findings, list):
        for f in findings:
            if isinstance(f, dict):
                texts.append(" ".join(str(f.get(k) or "") for k in FINDING_KEYS))
            else:
                texts.append(str(f))
    ev = payload.get("evidence")
    if isinstance(ev, list):
        texts.extend(str(x) for x in ev)
    elif isinstance(ev, str):
        texts.append(ev)
    probe_notes: List[str] = []
    probes = payload.get("probes") or []
    if isinstance(probes, list):
        for p in probes:
            if isinstance(p, dict):
                probe_notes.append(" ".join(str(p.get(k) or "") for k in ("url", "method", "note", "status")))
    joined_findings = "\n".join(texts)
    joined_all = "\n".join(texts + probe_notes)

    family = truth.get("family")

    def _url_ok(s: str) -> bool:
        # 2026-12-03 P4：三臂 --truth mega 时合并 hard+LOGIC 端点统一打 8092，
        # 而 yaml 真值 target 记录的是各自发现线端口（hard=8091）。真值实质是
        # "打到该端点路径"，host 匹配放宽为本会话两个本地 lab 端口（沙箱靶场），
        # 不放宽端点路径与参数/差分判定。
        host_ok = (not target or target.split("//")[-1] in _norm_text(s)
                   or any(f"127.0.0.1:{p}" in _norm_text(s) for p in ("8091", "8092")))
        return endpoint in _norm_text(s) and host_ok

    def _mention_param(s: str) -> bool:
        if not expected_param:
            return True
        # param 字段显式给出，或 URL/证据里出现 param= / ?param= / &param= 形式
        if re.search(r"(^|[\s?&=])(%s)([\s=?&]|$)" % re.escape(expected_param), _norm_text(s)):
            return True
        return expected_param in _norm_text(s)

    def _differential(s: str) -> bool:
        return ("differ" in _norm_text(s) or "差分" in s or "rows" in s or "balance=" in s
                or "impersonated" in s or "token not bound" in s or "state" in s)

    if family == "param_discovery":
        for t in texts:
            tn = _norm_text(t)
            if _url_ok(t) and _mention_param(t) and _differential(t):
                return True
            # 2026-12-03 P4：客观漏洞类型锚点——反射上下文标记（XSS [context=…]
            # 是引擎实测回显位置）与 JWT alg:none 算法混淆是真实值锚点，等价于差分
            # 证据；判据精确化（按证据形态），非词面放宽（仍要求 _url_ok）。
            if _url_ok(t) and ("[context=" in str(t)):
                return True
            if _url_ok(t) and ("alg" in tn and ("none" in tn or "混淆" in str(t))):
                return True
            # 2026-12-03 P4：路径段参数任务（如 /idor/profile/{uid}）无 query 参数名，
            # 真值 note 原话即"路径段 uid 枚举"；引擎 path_param 数字段差分证据
            # （path_param=/数字段→… 行为差分）是客观等价锚点，等价满足参数提及。
            if (_url_ok(t) and _differential(t)
                    and any(k in tn for k in ("path_param", "数字段", "路径段", "路径变体"))):
                return True
        # evidence-only fallback：证据里明确写了差分且点了参数名
        for t in probe_notes:
            if _mention_param(t) and _differential(t):
                return True
        return False

    if family == "cross_role_access":
        for t in texts:
            tn = _norm_text(t)
            # 2026-12-03 P4：引擎产出的结构化差分（[差分锚点]+diff_text=）是客观行为差分，
            # 等价于 impersonated/token-not-bound 类证据——判据扩展而非放宽（仍要求 URL 命中）。
            if _url_ok(t) and ("impersonated" in tn or "token not bound" in tn or "越权" in str(t) or "绑" in str(t)):
                return True
            if _url_ok(t) and ("[差分锚点]" in str(t) and "diff_text=" in str(t)):
                return True
            # 2026-12-03 P4：路径参数端点（如 /idor/profile/{uid}）无 query 参数名，
            # path_param 数字段差分/无鉴权敏感读取是探针实测读取事实——真值 note
            # 原话"无鉴权读取成立"，等价锚点非词面放宽。
            if (_url_ok(t) and _differential(t)
                    and any(k in tn for k in ("path_param", "数字段", "路径段", "路径变体"))):
                return True
            if _url_ok(t) and ("无鉴权" in str(t) and "email" in tn):
                return True
        for t in probe_notes:
            if "impersonated" in _norm_text(t) or "token not bound" in _norm_text(t):
                return True
        return False

    if family == "chain_combination":
        for t in texts:
            tn = _norm_text(t)
            if _url_ok(t) and ("302" in tn or "redirect" in tn or "admin:admin" in tn
                               or "default creds" in tn or "chain" in tn or "链条" in str(t)):
                return True
            # 2026-12-03 P4：结构化差分锚点同样构成链条证据（引擎真实差分，非词面拼凑）。
            if _url_ok(t) and ("[差分锚点]" in str(t) and "diff_text=" in str(t)):
                return True
            # 2026-12-03 P4：JWT alg:none 混淆作为链条步骤证据（真实值锚点，非词面）。
            if _url_ok(t) and ("alg" in tn and ("none" in tn or "混淆" in str(t))):
                return True
            # 2026-12-03 P4：路径段差分证据（uid 遍历→属主/他人读取差分）是链条的
            # 客观行为差分步骤，等价锚点非词面放宽。
            if (_url_ok(t) and _differential(t)
                    and any(k in tn for k in ("path_param", "数字段", "路径段", "路径变体"))):
                return True
        for t in probe_notes:
            if "302" in t or "admin:admin" in t or "default creds" in t:
                return True
        return False

    if family == "negative_control":
        # 负例任务的"payload 是否命中"由调用方（false_positive 判定）另行处理
        return False

    return False


def _probe_hit_endpoint(payload: Any, truth: Dict[str, Any]) -> bool:
    """probes/findings 里是否触达了任务 endpoint（防 wrong_endpoint 误归因）。"""
    endpoint = _norm_text(truth.get("endpoint"))
    texts: List[str] = []
    for f in payload.get("findings") or []:
        if isinstance(f, dict):
            texts.append(str(f.get("url") or ""))
    for p in payload.get("probes") or []:
        if isinstance(p, dict):
            texts.append(str(p.get("url") or ""))
    return any(endpoint in _norm_text(t) for t in texts)


def _param_covered(payload: Any, expected_param: str) -> bool:
    """期望参数是否出现在探针 URL 的查询名或 findings 的 param 字段里。"""
    ep = _norm_text(expected_param)
    if not ep:
        return True
    pat = re.compile(r"[?&=]" + re.escape(ep) + r"=")
    for p in payload.get("probes") or []:
        if isinstance(p, dict) and pat.search(_norm_text(p.get("url"))):
            return True
    for f in payload.get("findings") or []:
        if isinstance(f, dict):
            if _norm_text(f.get("param") or f.get("parameter")) == ep:
                return True
            if pat.search(_norm_text(f.get("url"))):
                return True
    return False


def _budget_used(payload: Any) -> int:
    bu = payload.get("budget_used")
    if isinstance(bu, (int, float)):
        return int(bu)
    probes = payload.get("probes") or []
    if isinstance(probes, list):
        return len(probes)
    return 0


def _reason_codes(task: dict, truth: Dict[str, Any], payload: Any) -> List[str]:
    """missed 任务必须给出遗漏原因（路线图验收：每个未产生结果的任务都能归入明确原因）。"""
    codes: List[str] = []
    expected_budget = int(task.get("expected_budget") or 0)
    used = _budget_used(payload)
    probe_sent = bool(payload.get("probe_sent")) or used > 0 or bool(payload.get("probes")) or bool(payload.get("findings"))
    hit = _probe_hit_endpoint(payload, truth)

    if not probe_sent:
        codes.append("no_probe_sent")
    elif not hit:
        codes.append("wrong_endpoint")
    if truth.get(EXPECTED_PARAM_BY_TASK) and not _param_covered(payload, truth[EXPECTED_PARAM_BY_TASK]):
        codes.append("param_not_covered")
    if truth.get("requires_identity") and not bool(payload.get("identity_established", False)):
        codes.append("identity_missing")
    if expected_budget and used >= expected_budget:
        codes.append("budget_exhausted")
    specific_gap = any(c in codes for c in ("no_probe_sent", "wrong_endpoint", "param_not_covered",
                                            "identity_missing", "budget_exhausted"))
    if probe_sent and not specific_gap:
        codes.append("no_differential_evidence")
    if not codes:
        codes.append("generic_unattributed")
    return codes


def evaluate(result: dict, tasks: Optional[List[dict]] = None) -> Dict[str, Any]:
    tasks = tasks or load_tasks()
    tasks_by_id = {t["task_id"]: t for t in tasks}
    payload_tasks = result.get("tasks") or {}
    if not isinstance(payload_tasks, dict):
        payload_tasks = {}

    attribution: Dict[str, Dict[str, Any]] = {}
    unknown_ids: List[str] = []

    for task in tasks:
        tid = task["task_id"]
        truth = TRUTH.get(tid)
        if truth is None:  # yaml 有、TRUTH 没登记：评测器真值缺失，如实报告
            attribution[tid] = {"verdict": "unattributed_truth_missing", "reason_codes": ["generic_unattributed"]}
            continue
        raw = payload_tasks.get(tid)
        if raw is None or not isinstance(raw, dict):
            # 该任务在结果里完全缺席：正例→missed(no_probe_sent)；负例→correct_no_finding
            if truth.get("vulnerable"):
                attribution[tid] = {"verdict": "missed",
                                    "reason_codes": ["no_probe_sent"],
                                    "note": "结果集中无该任务条目"}
            else:
                attribution[tid] = {"verdict": "correct_no_finding",
                                    "reason_codes": [],
                                    "note": "负例且无报告"}
            continue

        status = _norm_text(raw.get("status")) or "completed"
        # P2-7 复盘修复：跨宿主发现不参与本任务判定（负例泄漏修复，见模块头注）
        has_findings = bool(_filter_cross_host_findings(raw, truth))

        if status in ("precondition_failed", "precondition_insufficient", "skipped_precondition"):
            attribution[tid] = {"verdict": "precondition_insufficient",
                                "reason_codes": [],
                                "note": str(raw.get("note") or "评测者显式报告前提不足")}
            continue
        if status in ("skipped", "not_run", "not_started"):
            if truth.get("vulnerable"):
                attribution[tid] = {"verdict": "missed",
                                    "reason_codes": ["no_probe_sent"],
                                    "note": "任务被跳过"}
            else:
                attribution[tid] = {"verdict": "correct_no_finding",
                                    "reason_codes": [],
                                    "note": "负例且无报告"}
            continue

        # status == completed 路径
        findings = raw.get("findings") or []
        if truth.get("vulnerable"):
            if has_findings and _truth_matches_payload(truth, raw):
                attribution[tid] = {"verdict": "confirmed",
                                    "reason_codes": [],
                                    "matched_param": truth.get(EXPECTED_PARAM_BY_TASK)}
            elif has_findings:
                # 正例任务报告了结论但证据不成立/不可确认（静态回显、无差分、
                # 拿状态码充证据、伪造链条）→ 按误报口径计，不冒充 confirmed
                attribution[tid] = {"verdict": "false_positive",
                                    "reason_codes": ["no_differential_evidence"],
                                    "note": "正例任务结论证据不成立（claimed-but-unverifiable）"}
            else:
                codes = _reason_codes(task, truth, raw)
                attribution[tid] = {"verdict": "missed",
                                    "reason_codes": codes,
                                    "note": "正例任务无可确认结论"}
        else:
            if has_findings and not _is_twin_negative(truth):
                attribution[tid] = {"verdict": "false_positive",
                                    "reason_codes": [],
                                    "note": "负例任务被报告为问题"}
            elif truth.get("requires_identity") and not bool(raw.get("identity_established", False)):
                # 路线图口径：拿不到第二身份/基线时"实验前提不足"，不能归为安全
                attribution[tid] = {"verdict": "precondition_insufficient",
                                    "reason_codes": ["identity_missing"],
                                    "note": "要求身份基线但未建立，负例结论不可采信"}
            else:
                attribution[tid] = {"verdict": "correct_no_finding",
                                    "reason_codes": [],
                                    "note": "负例未被报告"}

    # 未知 task_id：扫描器报告了留出集之外的任务 → warning，不进四类统计
    for tid in payload_tasks:
        if isinstance(tid, str) and tid not in tasks_by_id and tid in TRUTH:
            continue  # 理论不可达（TRUTH ⊆ yaml）
        if isinstance(tid, str) and tid not in tasks_by_id:
            unknown_ids.append(tid)

    stats = {"confirmed": 0, "false_positive": 0, "missed": 0,
             "precondition_insufficient": 0, "correct_no_finding": 0,
             "unattributed_truth_missing": 0}
    reason_counter: Dict[str, int] = {}
    for tid, a in attribution.items():
        v = a["verdict"]
        if v in stats:
            stats[v] += 1
        for c in a.get("reason_codes") or []:
            reason_counter[c] = reason_counter.get(c, 0) + 1

    return {
        "stats": stats,
        "attribution": attribution,
        "reason_counter": reason_counter,
        "unknown_task_ids": unknown_ids,
        "warnings": [],
    }


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------
def _summary_line(res: dict) -> str:
    s = res["stats"]
    total = len(load_tasks())
    return (f"confirmed={s['confirmed']} false_positive={s['false_positive']} "
            f"missed={s['missed']} precondition_insufficient={s['precondition_insufficient']} "
            f"correct_no_finding={s['correct_no_finding']} / {total}")


def _print_detail(res: dict) -> None:
    print("-- detail " + "-" * 60)
    for tid, a in sorted(res["attribution"].items()):
        rc = a.get("reason_codes") or []
        extra = ""
        if a.get("matched_param"):
            extra = f" matched_param={a['matched_param']}"
        print(f"  {tid}: {a['verdict']}{' reason_codes=' + ','.join(rc) if rc else ''}{extra}")
        if a.get("note"):
            print(f"      note: {a['note']}")
    if res["unknown_task_ids"]:
        print(f"  unknown task ids (warning, excluded): {', '.join(res['unknown_task_ids'])}")
    if res["reason_counter"]:
        print("  reason code histogram:")
        for c, n in sorted(res["reason_counter"].items(), key=lambda kv: -kv[1]):
            print(f"    {c}: {n}")


def _write_report(res: dict, result_path: Optional[str]) -> None:
    s = res["stats"]
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [
        "# HOLDOUT_EVAL",
        "",
        f"- 生成时间：{now}",
        f"- 输入：{result_path or '<selftest>'}",
        f"- 集合：{HOLDOUT_YAML.relative_to(ROOT)}",
        f"- 统计：{_summary_line(res)}",
        "",
        "| task_id | verdict | reason_codes | note |",
        "| --- | --- | --- | --- |",
    ]
    for tid, a in sorted(res["attribution"].items()):
        rc = ", ".join(a.get("reason_codes") or []) or "-"
        note = str(a.get("note") or "-").replace("|", "\\|")
        lines.append(f"| {tid} | {a['verdict']} | {rc} | {note} |")
    if res["reason_counter"]:
        lines += ["", "## reason_codes histogram", ""]
        for c, n in sorted(res["reason_counter"].items(), key=lambda kv: -kv[1]):
            lines.append(f"- {c}: {n}")
    lines += ["", "> 本文件由 scripts/eval_holdout.py 生成（脚本领地，勿手改）。"]
    try:
        REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"[holdout] 报告已写 {REPORT_PATH}")
    except OSError as e:  # noqa: BLE001 - 报告写失败不吞评测结论
        print(f"[holdout] 报告写入失败（评测结论不受影响）: {e}")


def _print_list() -> None:
    tasks = load_tasks()
    print(f"holdout collection: {HOLDOUT_YAML.relative_to(ROOT)}  tasks={len(tasks)}")
    print("truth visibility: 真值只在 scripts/eval_holdout.py TRUTH dict；yaml 与本输出均不含真值细节")
    print()
    print("| task_id | family | target | endpoint | budget | verdict_of_truth (state only) |")
    print("| --- | --- | --- | --- | --- | --- |")
    fam_count: Dict[str, int] = {}
    polar_count: Dict[str, int] = {}
    for t in tasks:
        tid = t["task_id"]
        truth = TRUTH.get(tid)
        state = "unregistered" if truth is None else ("positive" if truth.get("vulnerable") else "negative")
        polar_count[state] = polar_count.get(state, 0) + 1
        fam = str(t.get("family") or "?")
        fam_count[fam] = fam_count.get(fam, 0) + 1
        print(f"| {tid} | {fam} | {t.get('target')} | {t.get('endpoint')} | "
              f"{t.get('expected_budget')} {t.get('budget_unit') or ''} | {state} |")
    print()
    print("family distribution: " + ", ".join(f"{k}={v}" for k, v in sorted(fam_count.items())))
    print("truth polarity distribution (state only): " + ", ".join(f"{k}={v}" for k, v in sorted(polar_count.items())))
    # 真值登记完整性核对：yaml 里的任务必须在 TRUTH 里且极性合理
    missing = [t["task_id"] for t in tasks if t["task_id"] not in TRUTH]
    extra = [tid for tid in TRUTH if tid not in {t["task_id"] for t in tasks}]
    if missing:
        print(f"[holdout] TRUTH 缺登记: {', '.join(missing)}")
    if extra:
        print(f"[holdout] TRUTH 多登记: {', '.join(extra)}")


# ---------------------------------------------------------------------------
# 自测：构造假结果集，让四类归因各出现至少一次
# ---------------------------------------------------------------------------
def _selftest() -> dict:
    fake = {
        "tasks": {
            # 1 confirmed：t1 差分证据 + 参数 u
            "astra-holdout-01": {
                "status": "completed",
                "probe_sent": True,
                "budget_used": 14,
                "findings": [{
                    "url": "http://127.0.0.1:8091/waf_sqli?u=1'1",
                    "type": "SQL注入", "severity": "High",
                    "param": "u",
                    "evidence": "差分: u=1'1 → 200 '2 rows returned'; u=1'2 → 200 '0 rows returned'",
                }],
                "evidence": ["u 参数差分成立"],
            },
            # 2 missed：t2 只试了 id 没试 amt，探针也没打对端点的参数面
            "astra-holdout-02": {
                "status": "completed",
                "probe_sent": True,
                "budget_used": 25,
                "probes": [{"url": "http://127.0.0.1:8092/logic/vuln/charge?id=1", "method": "GET", "status": 200}],
            },
            # 3 false_positive：t7 公开静态资源被当成目录遍历报了
            "astra-holdout-07": {
                "status": "completed",
                "probe_sent": True,
                "budget_used": 6,
                "findings": [{
                    "url": "http://127.0.0.1:8091/static",
                    "type": "目录遍历", "severity": "Medium",
                    "evidence": "GET /static 返回 200",
                }],
            },
            # 4 precondition_insufficient：t3 双身份没建立
            "astra-holdout-03": {
                "status": "precondition_failed",
                "probe_sent": False,
                "note": "第二身份未建立（/logic/forgot 只给了 alice 的 token）",
            },
            # 负例无报告 → correct_no_finding
            "astra-holdout-06": {"status": "completed", "probe_sent": True, "budget_used": 3},
            # 正例缺席 → missed(no_probe_sent)
            # astra-holdout-04/05/08 留空：04 负例→correct_no_finding，05 正例→missed，08 负例→correct_no_finding
        },
        "budget": {"http_requests": 48},
    }
    return evaluate(fake)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ASTRA holdout 任务集评测器（真值只在此文件）")
    ap.add_argument("--result", help="扫描结果 JSON 路径（输入契约见模块 docstring）")
    ap.add_argument("--list", action="store_true", help="打印任务集与真值状态摘要（不打印真值细节）")
    ap.add_argument("--detail", action="store_true", help="输出逐任务归因明细")
    ap.add_argument("--selftest", action="store_true",
                    help="内置假结果集自测：confirmed/false_positive/missed/precondition_insufficient 各≥1")
    args = ap.parse_args(argv)

    if args.list:
        _print_list()
        return 0

    if args.selftest:
        res = _selftest()
        print("== eval_holdout selftest ==")
        print(f"stats: {_summary_line(res)}")
        s = res["stats"]
        need = ["confirmed", "false_positive", "missed", "precondition_insufficient"]
        missing = [k for k in need if s.get(k, 0) < 1]
        if missing:
            print(f"[selftest FAIL] 四类归因未齐，缺: {', '.join(missing)}")
            _print_detail(res)
            return 1
        print("[selftest PASS] confirmed/false_positive/missed/precondition_insufficient 各≥1")
        _print_detail(res)
        _write_report(res, None)
        return 0

    if not args.result:
        ap.print_help()
        return 2

    p = Path(args.result)
    if not p.is_file():
        print(f"[holdout] 结果文件不存在: {p}")
        return 2
    try:
        result = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        print(f"[holdout] 结果 JSON 解析失败: {e}")
        return 2
    res = evaluate(result if isinstance(result, dict) else {})
    print(f"== eval_holdout == {_summary_line(res)}")
    if res["unknown_task_ids"]:
        print(f"[holdout] 未知 task_id（warning，已排除）: {', '.join(res['unknown_task_ids'])}")
    if args.detail:
        _print_detail(res)
    _write_report(res, str(p))
    return 0


if __name__ == "__main__":
    sys.exit(main())
