# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the v100 taskgen phase."""
import asyncio
import json
import os
import re
import time
# List 用于 _apply_ai_skip 的签名与变量注解（2026-09-18 补齐：此前缺失，py3.11/3.12 下
# import 本模块会因函数注解求值抛 NameError；本机 py3.14 有 PEP 649 延迟注解故未暴露）
from typing import List, Optional

from vulnclaw.ai.v100.batch_processor import BatchProcessor
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.auth.session_manager import get_session_manager
from vulnclaw.core.scan_profiles import engine_allowlist_for
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import cap, endpoint_key, endpoint_url, merge_endpoints

# 性能优化1：静态资源扩展名（源头丢弃，不进入引擎检测流程）
STATIC_RESOURCE_EXTENSIONS = frozenset({
    '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.bmp',
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.mp4', '.webm', '.mp3', '.ogg', '.wav',
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.zip', '.tar', '.gz', '.bz2', '.7z', '.rar',
    '.map', '.webp', '.avif',
})


def _is_static_resource_url(url: str) -> bool:
    """判断 URL 是否指向静态资源文件（无参数可注入，检测收益≈0）。"""
    if not url:
        return False
    try:
        from urllib.parse import urlparse

        path = urlparse(url).path.lower()
    except Exception:  # noqa: BLE001
        path = url.split('?')[0].split('#')[0].lower()
    return any(path.endswith(ext) for ext in STATIC_RESOURCE_EXTENSIONS)


def _same_origin(scan_target: str, url: str) -> bool:
    """参数池条目是否与本次扫描目标同源（scheme + host + 有效端口）。

    param_candidates.jsonl 是**跨扫描累积**的全局池，历史目标条目会残留；
    若不过滤，扫 A 会把池里 B 的 URL 当任务打过去（实测：8791 扫描打到 8090）。
    fail-closed：无法判定同源即丢弃。
    """
    try:
        from urllib.parse import urlparse

        def _origin(u: str):
            p = urlparse(str(u or ""))
            scheme = (p.scheme or "").lower()
            host = (p.hostname or "").lower()
            if not scheme or not host:
                return None
            port = p.port if p.port is not None else (443 if scheme == "https" else 80)
            return (scheme, host, port)

        a = _origin(scan_target)
        b = _origin(url)
        return a is not None and a == b
    except Exception:  # noqa: BLE001
        return False


# 2026-09-22：同内容端点被折叠后**仍然要跑**的"与 body 无关"的检查。
# 这些引擎的判据只看响应头/状态行为/协议层，不看页面正文 ⇒ 让同内容的非代表端点跑它们
# 不构成重复劳动（而参数注入/反射/模板类检测在相同 body 上跑就是纯重复）。
_HEADER_ONLY_ENGINES = frozenset({
    "security_headers", "cors", "host_header", "cache_poison",
    "verb_tampering", "http2_ws", "api_version",
})


def _scope_allowed(url: str) -> bool:
    """2026-09-22（全流程排查修复3）：taskgen 侧 scope 预过滤。

    实测 fonts.googleapis.com/css?family= 这类第三方域端点被生成成任务，直到执行层
    [D2] 才被剔除 —— 白烧一个队列位 + 一条 pick 日志。此处用平台既有 url_in_scope
    在入队前拦截（scope 未配置时放行 = fail-open，与全局口径一致）。
    """
    try:
        from vulnclaw.core.http_client import url_in_scope
        return bool(url_in_scope(url))
    except Exception:  # noqa: BLE001 - 判定失败时保持旧行为（放行，由执行层兜底）
        return True


def _normalize_endpoint_target(url: str) -> str:
    """端点级归一化键（单一权威实现已上移至 `core.utils.endpoint_key`）。

    保留本函数只为不改既有调用点与测试：语义与历史完全一致（scheme/host 小写、去
    fragment/query/尾部 '/'、去默认端口；解析失败返回 ""，调用方须视为"不可归一"）。
    """
    return endpoint_key(url)


def _params_from_endpoint_query(url: str) -> List[str]:
    """从端点 URL 自带 query 派生待测参数名；无（合法）query 退化为 ["id"]。

    JS 端点循环与其参数提示预扫描共用同一份推导逻辑（避免两处实现漂移）。

    2026-09-22：加**参数名卫生闸门**。实测一轮队列里出现 `<%- year %>`、
    `<%- period.value %>`（EJS/Handlebars 模板片段）与 `amp;flowEntry`、`amp;o2v`
    （HTML 实体 `&amp;` **未解码**就按 `&` 切分）——它们来自页面/JS 里的 URL 文本，
    不是真实请求参数，却各占一个任务 × 90s 超时（纯白烧且必误报）。
    """
    from vulnclaw.core.utils import normalize_param_name

    _q = url.split('?', 1)[1] if '?' in url else ''
    # normalize 会顺带修掉 `amp;xxx` 这种 HTML 实体残留，并丢掉模板片段
    _names = [normalize_param_name(p.split('=', 1)[0])
              for p in _q.split('&') if '=' in p]
    _sane = [n for n in _names if n]
    return _sane or ["id"]


# 凭据类参数提示词：命中即视为鉴权/密钥材料，不应进入通用注入模糊循环
# （fuzzing API key / token 值做 SQLi/XSS 收益极低且易触发 WAF；token 类
# 专用引擎仍可在其自身逻辑里覆盖必要场景）。
CREDENTIAL_PARAM_HINTS = (
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
    "api-key", "authorization", "auth_token", "auth-token", "cookie",
    "session", "credential", "private_key", "access_key", "accesskey",
    "client_secret", "bearer", "jwt", "csrf_token", "xsrf_token",
)


def _signer_augment(url: str):
    """K.3：SignerPool 命中则返回带合法签名的 URL，否则 None（绝不抛错）。"""
    try:
        from vulnclaw.ai.js_retriever.signer_pool import signer_pool
        return signer_pool.augment_url(url)
    except Exception:  # noqa: BLE001
        return None


def _is_credential_param(param: str) -> bool:
    """判断参数名是否属于凭据/密钥类，应跳过通用注入模糊。"""
    if not param:
        return False
    p = param.lower()
    return any(hint in p for hint in CREDENTIAL_PARAM_HINTS)


async def _scan_idor(self):
    # ---- B 方案差分线（2026-09-08）：双会话差分水平越权，单身份也自动配对匿名身份 ----
    await self._run_idor_dual_session_line()
    await self._run_veteran_digest_line()
    await self._run_invariant_diff_line()
    await self._run_playbook_line()
    await self._run_symbolic_line()
    await self._run_chain_planner_line()
    try:
        from vulnclaw.modules.vuln_scanner import scan_idor
        session_mgr = get_session_manager()
        roles = session_mgr.get_roles()
        if len(roles) < 2:
            logger.info("ℹ️ [IDOR] skipped: at least two roles are required")
            return
        logger.info(f"🎯 [IDOR] 使用 {len(roles)} 个角色扫查...")
        all_params = self._recon_brief.get("url_params", [])
        if not all_params:
            all_params = ["id", "user", "page", "file"]
        idor_findings = []
        for param in cap(all_params, settings.max_idor_params):
            test_url = self.target
            if '?' not in test_url:
                test_url += f"?{param}=1"
            else:
                test_url += f"&{param}=1"
            try:
                results = await scan_idor(test_url, session_mgr, roles)
                idor_findings.extend(results)
            except Exception:  # noqa: BLE001
                audit_suppressed()
        for f in idor_findings:
            self._add_finding(f)
            self._idor_findings += 1
        logger.info(f"   ✅发现 {len(idor_findings)} 个IDOR漏洞")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ IDOR扫描失败: {e}")
def _collect_invariant_candidates(brief, target: str = ""):
    """B2：收集"动作语义"候选端点（reset/charge/coupon/pay 等 hint 词命中）。"""
    from vulnclaw.engines.invariant_diff_engine import ACTION_HINTS
    from vulnclaw.core.utils import looks_like_template_url

    # 2026-09-21：改用 endpoint_url 取 URL（兼容 dict 形态）。原来只认裸字符串，而 recon
    # 同源爬虫 / deep-recon 合流写入的是 {"url","params"} 字典 ⇒ 本线在有爬虫结果时恒 0 候选。
    # 2026-09-22（全流程排查修复4）：实测该线 2 候选 → 0 发现 —— 端点池在自身流量过滤后
    # 变薄，深度线跟着枯竭。候选源扩展到 js_endpoints/apis（JS bundle 里常含 reset/coupon
    # 这类动作路径）；同时过滤模板片段 URL（`<%- x %>` 不是真实端点，白跑深挖）。
    _pool = list((brief or {}).get("crawled_endpoints", []) or [])
    _pool += list((brief or {}).get("js_endpoints", []) or [])
    _pool += list((brief or {}).get("apis", []) or [])
    cands = [endpoint_url(u) for u in _pool]
    cands = [u for u in cands if u and not looks_like_template_url(str(u))]
    cands = cap(cands, 400)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))
    out, seen = [], set()
    for u in cands:
        p = str(u).split("?")[0]
        if p in seen or not p:
            continue
        seen.add(p)
        if ACTION_HINTS.search(p):
            out.append(u)
    return out


def _quota_log(line: str, limit: int, candidates: int, executed: int,
              findings: int = 0, note: str = "") -> None:
    """配额消耗遥测（观测第1步）：把'计划线预算 vs 实际候选'结构化落进 coverage 账本。

    目的：为"配额动态化"供数——saturated（候选被截断→该升预算/按规模推导）、
    wasted（配额没用满→纯浪费）。遥测失败绝不影响主流程（fail-open）。
    ``note`` 透传给 record_quota（如 "no_candidates"），标记该线早退原因。
    """
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        get_coverage_ledger().record_quota(
            line, limit, candidates, executed, findings=findings, note=note)
    except Exception:  # noqa: BLE001 - 遥测永不致命
        audit_suppressed()


async def _run_invariant_diff_line(self) -> int:
    """B2 差分不变量线：动作语义端点 → 不变量检查器 → finding。返回产出数。"""
    if not settings.invariant_diff_enabled:
        return 0
    try:
        from vulnclaw.engines.invariant_diff_engine import InvariantDiffEngine

        cands = _collect_invariant_candidates(self._recon_brief or {}, self.target or "")
        if not cands:
            logger.info("ℹ️ [INVARIANT] 无可疑动作语义端点，跳过")
            _quota_log("invariant_diff", int(settings.invariant_diff_max_probes or 30),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.invariant_diff_max_probes or 30)
        engine = InvariantDiffEngine()
        made = 0
        probed = 0
        for ep in cands[:budget]:
            probed += 1
            try:
                f = await engine.diagnose(ep)
            except Exception:  # noqa: BLE001 - 单候选失败不阻断
                continue
            if f:
                self._add_finding(f)
                made += 1
        logger.info(f"🔗 [INVARIANT] 差分不变量线：{len(cands)} 候选 → {made} 发现")
        _quota_log("invariant_diff", budget, len(cands), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [INVARIANT] 差分线异常: {e}")
        return 0

async def _run_playbook_line(self) -> int:
    """B3 剧本生成器线：LLM 功能语义标注 → 结构化剧本 → 逐动作差分。返回产出数。"""
    try:
        if not settings.playbook_enabled:
            return 0
        from datetime import datetime

        from vulnclaw.engines.playbook_engine import PlaybookEngine

        engine = PlaybookEngine()
        books = await engine.generate_playbooks(
            self._recon_brief or {}, self.target or "", session=self.session
        )
        max_books = int(settings.playbook_max_playbooks or 10)
        budget = float(settings.playbook_budget_s or 120)
        made = 0
        for book in books[:max_books]:
            book.generated_at = datetime.now().isoformat(timespec="seconds")
            try:
                f = await engine.execute(book, budget_s=budget)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"[PLAYBOOK] 执行剧本 {book.id} 失败: {exc}")
                continue
            if f:
                self._add_finding(f)
                made += 1
        logger.info(f"🎭 [PLAYBOOK] 剧本线：{len(books[:max_books])} 剧本 → {made} 发现")
        # B3.5 符号复核通道：剧本 → BusinessIR → A1 确定性求解。
        # 只在 A2 未产出 IR 时填充兜底（A2 优先：它得到的 IR 更全，
        # 含 LLM 逆向增强 + 观测交叉校验；B3 只做黑盒兜底）。
        # 不直接 _add_finding —— 遵对面纪律（未经验证推导不入报告）。
        try:
            from vulnclaw.engines.playbook_ir import playbooks_to_ir

            if not self._recon_brief.get("business_ir"):
                ir = playbooks_to_ir(books[:max_books], self.target or "")
                if ir.get("endpoints"):
                    self._recon_brief["business_ir"] = ir
                    logger.info(
                        f"🧠 [PLAYBOOK] 剧本 → BusinessIR（兜底）："
                        f"{len(ir['endpoints'])} 端点，unit_price={ir.get('unit_price')}"
                    )
                else:
                    logger.debug("[PLAYBOOK] 本轮无可用 IR 端点（跳过）")
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[PLAYBOOK] 符号复核通道不可用（跳过）: {exc}")
        return made
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"⚠️ [PLAYBOOK] 剧本线异常: {exc}")
        return 0


async def _run_symbolic_line(self) -> int:
    """A1 符号执行线：业务 IR → 目标谓词 → 约束求解 → 逻辑洞候选。

    覆盖"无 payload 特征"的六类逻辑洞（越权 / 金额篡改 / 数量越界 / 流程跳跃 /
    幂等破坏 / 数值溢出）。**依赖 A2 的 IR**（`brief["business_ir"]`）：
    IR 缺失 → 引擎 fail-closed 返回空，本线静默跳过（零成本、零误报）。

    安全与误报纪律：
      * 引擎默认 **dry-run**，只做推导不发请求；
      * 产出恒带 `needs_verification=True`，**默认不入报告**（只记日志），
        需显式打开 `symbolic_auto_report` 才落账 —— 未经验证的推导绝不污染报告。
    """
    try:
        if not settings.symbolic_enabled:
            return 0
        brief = self._recon_brief or {}
        if not isinstance(brief, dict):
            return 0
        if not brief.get("business_ir"):
            # A2 惰性构建：只在真正需要 IR 时构建一次（建完挂回 brief，供 A3 等复用）。
            # 失败一律跳过——IR 缺失不该影响任何其它产线。
            try:
                from vulnclaw.core.business_ir import attach_ir_to_brief, build_business_ir

                attach_ir_to_brief(brief, await build_business_ir(brief, self.target or ""))
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"🧠 [符号执行] IR 构建失败（跳过）: {exc}")
        if not brief.get("business_ir"):
            logger.debug("🧠 [符号执行] 无可用 IR，跳过本轮")
            return 0

        from vulnclaw.engines.symbolic_engine import SymbolicLogicEngine

        findings = await SymbolicLogicEngine().scan(
            self.target or "", self.session, recon_brief=brief)
        if not findings:
            return 0

        auto = bool(settings.symbolic_auto_report)
        made = 0
        for f in findings:
            f["needs_verification"] = True
            if auto:
                self._add_finding(f)
                made += 1
            else:
                logger.info(
                    f"🧠 [符号执行] 候选（待验证，未入报告）: "
                    f"{f.get('vuln_type')} {f.get('url')} payload={f.get('payload')}")
        logger.info(f"🧠 [符号执行] 候选 {len(findings)} 条 → 入账 {made} 条（auto={auto}）")
        return made
    except Exception as exc:  # noqa: BLE001 - 线异常不得阻断 extras
        logger.warning(f"⚠️ [符号执行] 线异常（fail-closed）: {exc}")
        return 0



def _collect_idor_candidates(brief, target: str = ""):
    """收集带 ID 类参数的候选端点 (url, param, value)。只使用真实观测端点（证据优先，宁缺毋滥）。"""
    from vulnclaw.engines.auth_engines import IDOREngine
    from vulnclaw.core.utils import looks_like_template_url

    _id = IDOREngine()
    seen = set()
    out = []
    # 2026-09-21：兼容 dict 形态。原来只认裸字符串，而 recon 同源爬虫 / deep-recon 合流 /
    # Burp 历史吸收（本轮已改）写入的是 {"url","params"} 字典 ⇒ 本线恒 0 候选
    # （实测 `[IDOR-双会话] 无带 ID 参数的候选端点，跳过`，3 个可用身份白装）。
    # 2026-09-22（全流程排查修复4）：实测该线 3 对身份×2 候选 → 0 发现 —— 端点池
    # 在自身流量过滤后变薄。候选源扩展到 js_endpoints/apis（JS 里常带 ?id=/uid= 形态的
    # 端点），并过滤模板片段 URL；双会话线是最接近"赏金可提交"的产出形态，候选层不能饿死。
    _pool = list((brief or {}).get("crawled_endpoints", []) or [])
    _pool += list((brief or {}).get("js_endpoints", []) or [])
    _pool += list((brief or {}).get("apis", []) or [])
    cands = [endpoint_url(u) for u in _pool]
    cands = [u for u in cands if u and not looks_like_template_url(str(u))]
    cands = cap(cands, 400)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))
    for u in cands:
        for param, value in _id._extract_id_params(u):
            key = (u, param)
            if key in seen:
                continue
            seen.add(key)
            out.append((u, param, value))
    return out


async def _run_chain_planner_line(self) -> int:
    """A3 链规划器线：业务 IR + 已有 findings → 攻击链规划（干跑自证）→ 候选 finding。

    委派给 `vulnclaw.ai.v100.planning.run_chain_planner_line`，保持单一定义，
    避免与 A2/A1 的 IR 读取逻辑重复。默认不入报告（与 A1 同纪律）。
    """
    from vulnclaw.ai.v100.planning import run_chain_planner_line

    return await run_chain_planner_line(self)


async def _run_idor_dual_session_line(self) -> int:
    """B 方案差分线：双会话差分水平越权，单身份也自动配对匿名身份。返回产出 finding 数。"""
    if not settings.idor_dual_session:
        return 0
    # 2026-09-24：profile 白名单闸门（声明≠接线收口最后一处）。
    # 模式生效且白名单不含 idor ⇒ 整条差分线不跑；解析失败 fail-open 为"照常跑"。
    try:
        from vulnclaw.core.scan_profiles import engine_allowlist_for
        _allow = engine_allowlist_for(self)
        if _allow is not None and "idor" not in _allow:
            logger.info("ℹ️ [IDOR-双会话] 模式白名单不含 idor，跳过差分线")
            return 0
    except Exception:  # noqa: BLE001 - 白名单解析失败不得打断
        pass
    try:
        from urllib.parse import urlparse as _up

        from vulnclaw.core.auth.session_manager import get_session_manager as _gsm
        from vulnclaw.core.biz_oracle import IdentityMatrix
        from vulnclaw.engines.biz_oracle_engines import DualSessionOracleEngine
    except Exception as e:  # noqa: BLE001 - 模块缺失时不阻断 extras
        logger.warning(f"⚠️ [IDOR-双会话] 差分线初始化失败: {e}")
        return 0
    try:
        session_mgr = _gsm()
        im = IdentityMatrix(session_mgr)
        domain = _up(self.target or "").netloc or ""
        if await im.ensure_second_identity(domain) is None:
            logger.info("ℹ️ [IDOR-双会话] 无可用第二身份，跳过差分线（fail-closed，不降级猜测）")
            _quota_log("idor_dual_session", int(settings.idor_max_probes or 40),
                       0, 0, note="no_second_identity")
            # 统一台账：整条越权差分线**没跑**是"没测到"而非"没问题"，
            # 复核 AI 需要据此决定是否补第二账号重跑（这也是本轮报告最该被复核的缺口之一）。
            self._pending_review_add(
                kind="gap", reason="no_second_identity",
                extra={"domain": domain, "line": "idor_dual_session",
                       "note": "无第二身份 ⇒ 水平越权/IDOR 差分未执行"})
            return 0
        # 多身份对（2026-09-17 增强）：--instruction 多账号 → 两两对比做 BOLA 越权。
        # 兼容性：只能构成 1 对时（单账号 + 匿名兜底），行为与改造前**完全一致**。
        # 预算纪律：`idor_max_probes` 仍然是**总探测数**上限（不是每对一份）——
        # 身份对变多时预算被分摊，**不会**把请求量按对数放大（防多账号打爆目标）。
        pairs = im.identity_pairs()
        if not pairs:
            logger.info("ℹ️ [IDOR-双会话] 未能构成对比身份对，跳过差分线（fail-closed）")
            _quota_log("idor_dual_session", int(settings.idor_max_probes or 40),
                       0, 0, note="no_identity_pair")
            return 0
        oracle = DualSessionOracleEngine()
        cands = _collect_idor_candidates(self._recon_brief or {}, self.target or "")
        if not cands:
            logger.info("ℹ️ [IDOR-双会话] 无带 ID 参数的候选端点，跳过")
            _quota_log("idor_dual_session", int(settings.idor_max_probes or 40),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.idor_max_probes or 40)
        made = 0
        probed = 0
        _seen_keys = set()
        for _a_role, _b_role in pairs:
            if made >= budget or probed >= budget:
                break
            if not im.set_pair(_a_role, _b_role):
                continue
            logger.info(f"👥 [IDOR-双会话] 身份对比: {_a_role} vs {_b_role}")
            for ep, param, val in cands[:budget]:
                if made >= budget or probed >= budget:
                    break
                probed += 1
                try:
                    f = await oracle.diagnose(ep, param, val, im, session_mgr)
                except Exception:  # noqa: BLE001 - 单候选失败不阻断
                    audit_suppressed()
                    continue
                if not f:
                    continue
                # 去重：多身份对会重复命中同一处越权（`(url, param, type)` 相同）→ 只报一次。
                # 并把"是哪两个身份对比出来的"写进 finding，便于人工复核（不参与判定）。
                _k = (str(f.get("url") or ""), str(f.get("parameter") or ""), str(f.get("type") or ""))
                if _k in _seen_keys:
                    continue
                _seen_keys.add(_k)
                try:
                    f["identity_pair"] = [_a_role, _b_role]
                except Exception:  # noqa: BLE001
                    pass
                self._add_finding(f)
                self._idor_findings = getattr(self, "_idor_findings", 0) + 1
                made += 1
        logger.info(
            f"🔑 [IDOR-双会话] 差分线完成：{len(pairs)} 对身份 × {len(cands)} 候选 "
            f"→ 探测 {probed}，发现 {made}"
        )
        _quota_log("idor_dual_session", budget, len(cands), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [IDOR-双会话] 差分线异常: {e}")
        return 0


async def _run_veteran_digest_line(self) -> int:
    """老手模拟器线（2026-09-24）：读桥 history → 语义清单 → 假设卡 → 单变量差分实验。

    与 payload 撒网车道互补：把「读请求-出假设-做实验」的老手手艺自动化。
    全程 fail-closed：匿名与登录态同内容=公开资源=非洞；判据不齐不出卡不出 finding。
    """
    if not settings.veteran_lane:
        return 0
    try:
        from vulnclaw.core.veteran_digest import run_veteran_lane
    except Exception as e:  # noqa: BLE001 - 模块缺失不阻断 extras
        logger.warning(f"⚠️ [老手线] 模块加载失败: {e}")
        return 0
    try:
        _cards, _findings = await run_veteran_lane(
            self.target or "",
            max_cards=int(settings.veteran_max_cards or 30))
        for _f in _findings:
            self._add_finding(_f)
        if _cards:
            logger.info(
                f"🧠 [老手线] 假设卡 {_cards} 张 → 候选发现 {len(_findings)} 条（未验证，走复核）")
        return len(_findings)
    except Exception as e:  # noqa: BLE001 - 单线失败不阻断主流程
        logger.warning(f"⚠️ [老手线] 执行异常: {e}")
        return 0


def _apply_ai_skip(
    engine_priority: dict,
    skip,
    p0_guard=None,
    max_ratio=None,
) -> List[str]:
    """把 AI 的 `skip_engines` **真正**应用（删除而非降分）—— 纯函数，便于测试。

    见 docs/records/incidents/2026-09-17-ai-skip-engines-not-applied.md —— 原实现只是降分 ⇒ `top-3 + 轮换`仍可能把降分后的引擎选进来，AI 实际无权删引擎。现改为**真删**并加两条保护：① P0 核心引擎永不删（AI 只看得到前 20 个，信息不完整）；② 单次删除数 ≤ max_ratio（默认 0.3），宁可少删不可漏测。

    Args:
        engine_priority: 引擎名 → 分数的可变字典（**原地修改**）。
        skip: AI 给出的待跳过引擎名列表。
        p0_guard: 受保护、永不删除的引擎名集合。
        max_ratio: 单次可删除的比例上限（None → 0.3）。

    Returns:
        实际被删除的引擎名列表（供审计与可解释：删了谁）。
    """
    p0 = set(p0_guard or ())
    try:
        ratio = 0.3 if max_ratio is None else float(max_ratio)
    except (TypeError, ValueError):
        ratio = 0.3
    ratio = max(0.0, min(1.0, ratio))
    total = len(engine_priority or {})
    # 上限至少 1：ratio=0 时仍允许删 1 个 —— 否则配置成 0 会静默禁用整条能力，
    # 容易被误读成"AI 计划没生效"。
    cap = max(1, int(total * ratio))
    dropped: List[str] = []
    for eng in (skip or []):
        if not isinstance(eng, str) or eng not in engine_priority:
            continue
        if eng in p0:
            logger.info(f"   🛡️ [AI计划] 拒绝跳过 P0 核心引擎: {eng}")
            continue
        if len(dropped) >= cap:
            logger.info(f"   🛡️ [AI计划] 跳过数已达上限 {cap}（{ratio:.0%}），忽略剩余")
            break
        engine_priority.pop(eng, None)
        dropped.append(eng)
    return dropped


def _collect_write_candidates(brief, target: str = ""):
    """收集"非幂等写操作"候选端点（并发竞态探测目标）。

    只取真实观测端点（forms 的 action 优先，其次 crawled_endpoints 的写语义路径），
    证据优先、宁缺毋滥——无候选则竞态线整条跳过。
    """
    import re as _re

    # 动作语义端点（可逆 + 不可逆都先识别，后面按闸门筛掉不可逆/资金类）
    hint = _re.compile(
        r"(?:/|^)(?:create|add|submit|order|pay|checkout|claim|coupon|withdraw|"
        r"transfer|recharge|cart|buy|apply|redeem|favorite|collect|"
        r"领|券|加购|收藏|兑换|申请)(?:/|$|[_-])",
        _re.IGNORECASE,
    )
    # 不可逆动作：命中即产生真实业务后果（下单/支付/结算/转账…），默认排除
    irreversible = _re.compile(
        r"(?:pay|payment|checkout|order|buy|purchase|submit|transfer|withdraw|"
        r"recharge|refund|settle|下单|支付|购买|结算|转账|提现|充值|退款|提交订单)",
        _re.IGNORECASE,
    )
    cands = []
    for form in (brief or {}).get("forms", []) or []:
        if not isinstance(form, dict):
            continue
        u = form.get("action") or form.get("url") or ""
        if isinstance(u, str) and u.startswith(("http://", "https://")):
            cands.append(u)
    # 2026-09-21：兼容 dict 形态（竞态线原为 str-only 过滤 ⇒ 爬虫结果对它不可见）
    cands.extend(
        u for u in (endpoint_url(x) for x in (brief or {}).get("crawled_endpoints", []) or [])
        if u)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))

    # 安全闸：白名单优先 + 资金类默认排除（竞态成功 = 真实业务/资金变动）
    allowlist = [s.strip() for s in str(
        settings.sequence_endpoint_allowlist or "").split(",") if s.strip()]
    allow_financial = bool(settings.sequence_allow_financial)
    allow_irreversible = bool(settings.sequence_allow_irreversible)
    financial = _re.compile(
        r"(?:pay|payment|transfer|withdraw|recharge|refund|提现|转账|支付|充值|退款)",
        _re.IGNORECASE,
    )

    seen, out = set(), []
    for u in cands:
        if u in seen or not hint.search(u):
            continue
        if allowlist and not any(a in u for a in allowlist):
            continue  # 白名单模式：只对显式指定的端点做竞态
        if not allow_irreversible and irreversible.search(u):
            continue  # 不可逆动作默认排除：命中即真实业务后果，不可撤销
        if not allow_financial and financial.search(u):
            continue  # 资金类端点默认排除，避免真实资金损失
        seen.add(u)
        out.append(u)
    return out


async def _run_sequence_chain_line(self) -> int:
    """多步序列 / 并发竞态线：对非幂等写操作候选端点做并发竞态探测。

    ⚠️ 副作用：竞态探测会真实重复提交业务动作（重复下单/领券/扣减），
    默认关闭（settings.sequence_chain_enabled=False），仅在明确授权且
    接受副作用时开启。返回产出 finding 数。
    """
    if not settings.sequence_chain_enabled:
        return 0
    try:
        from vulnclaw.engines.sequence_engines import SequenceChainEngine
    except Exception as e:  # noqa: BLE001 - 引擎缺失不阻断 extras
        logger.warning(f"⚠️ [序列链] 引擎初始化失败: {e}")
        return 0
    try:
        engine = SequenceChainEngine()
        cands = _collect_write_candidates(self._recon_brief or {}, self.target or "")
        if not cands:
            logger.info("ℹ️ [序列链] 无非幂等写操作候选端点，跳过")
            _quota_log("sequence_chain", int(settings.sequence_max_probes or 3),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.sequence_max_probes or 3)
        made = 0
        probed = 0
        for url in cands[:budget]:
            probed += 1
            try:
                f = await engine.detect_race(url, session=None, method="POST")
            except Exception:  # noqa: BLE001 - 单候选失败不阻断
                audit_suppressed()
                continue
            if f:
                self._add_finding(f)
                self._sequence_findings = getattr(self, "_sequence_findings", 0) + 1
                made += 1
        logger.info(f"🧩 [序列链] 完成：{len(cands)} 候选 → {made} 发现")
        _quota_log("sequence_chain", budget, len(cands), probed, made)
        return made
    except Exception as e:  # noqa: BLE001 - 序列线异常不阻断 extras
        logger.warning(f"⚠️ [序列链] 异常（fail-closed 跳过）: {e}")
        return 0


def _collect_probe_endpoints(brief, target: str = ""):
    """收集可供声明/元orphic 探针使用的端点。

    探针必须有"可控点"才有意义，因此优先带 query 的 URL；
    只取真实观测端点（crawled_endpoints / forms action），证据优先。
    """
    eps = []
    for _it in (brief or {}).get("crawled_endpoints", []) or []:
        # 2026-09-21：兼容 dict 形态（探针线原为 str-only 过滤 ⇒ 爬虫结果对它不可见）
        u = endpoint_url(_it)
        if u.startswith(("http://", "https://")):
            eps.append(u)
    for form in (brief or {}).get("forms", []) or []:
        if not isinstance(form, dict):
            continue
        u = form.get("action") or form.get("url") or ""
        if isinstance(u, str) and u.startswith(("http://", "https://")):
            eps.append(u)
    if target and str(target).startswith(("http://", "https://")):
        eps.insert(0, str(target))

    seen, uniq = set(), []
    for u in eps:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    # 带 query 的排前面（无参数的端点没有可控点，探针无事可做）
    uniq.sort(key=lambda x: ("?" not in x, len(x)))
    return uniq


async def _run_vulnspec_line(self) -> int:
    """声明驱动产线：对候选端点执行内置漏洞声明集。

    价值：覆盖老引擎够不到的注入位置（JSON / header / cookie / 路径段），
    并以"加声明不加代码"的方式覆盖 22 类漏洞。返回产出 finding 数。
    """
    if not settings.vulnspec_line_enabled:
        return 0
    try:
        from vulnclaw.core.attack_surface import spec_from_url
        from vulnclaw.core.vulnspec import SpecRunner
    except Exception as e:  # noqa: BLE001 - 模块缺失不阻断 extras
        logger.warning(f"⚠️ [声明线] 初始化失败: {e}")
        return 0
    try:
        eps = _collect_probe_endpoints(self._recon_brief or {}, self.target or "")
        if not eps:
            logger.info("ℹ️ [声明线] 无候选端点，跳过")
            _quota_log("vulnspec", int(settings.vulnspec_max_endpoints or 10),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.vulnspec_max_endpoints or 10)
        runner = SpecRunner()
        made = 0
        probed = 0
        for ep in eps[:budget]:
            probed += 1
            try:
                findings = await runner.run(spec_from_url(ep, "GET"))
            except Exception:  # noqa: BLE001 - 单端点失败不阻断
                audit_suppressed()
                continue
            for f in findings or []:
                self._add_finding(f)
                made += 1
        logger.info(f"📐 [声明线] 完成：{len(eps)} 候选 → {made} 发现")
        _quota_log("vulnspec", budget, len(eps), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [声明线] 异常（fail-closed 跳过）: {e}")
        return 0


async def _run_metamorphic_line(self) -> int:
    """元orphic 不变量产线：跨业务通用的逻辑漏洞元规则（零业务知识）。

    只读元规则（ID 越权候选）随开关默认执行；金额篡改 / 重放等会改变业务状态的
    规则由 `metamorphic_allow_state_changing` 另行控制（默认关闭）。
    """
    if not settings.metamorphic_line_enabled:
        return 0
    try:
        from vulnclaw.core.attack_surface import spec_from_url
        from vulnclaw.engines.metamorphic_engines import MetamorphicEngine
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [元规则线] 初始化失败: {e}")
        return 0
    try:
        eps = _collect_probe_endpoints(self._recon_brief or {}, self.target or "")
        if not eps:
            logger.info("ℹ️ [元规则线] 无候选端点，跳过")
            _quota_log("metamorphic", int(settings.metamorphic_max_endpoints or 10),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.metamorphic_max_endpoints or 10)
        engine = MetamorphicEngine()
        made = 0
        probed = 0
        for ep in eps[:budget]:
            probed += 1
            try:
                findings = await engine.probe_spec(spec_from_url(ep, "GET"))
            except Exception:  # noqa: BLE001
                audit_suppressed()
                continue
            for f in findings or []:
                self._add_finding(f)
                made += 1
        logger.info(f"🧩 [元规则线] 完成：{len(eps)} 候选 → {made} 发现")
        _quota_log("metamorphic", budget, len(eps), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [元规则线] 异常（fail-closed 跳过）: {e}")
        return 0


async def _run_nuclei_community_line(self) -> int:
    """C 方案社区线：Nuclei 社区模板通用检测（主域根 + 端点预算）。返回产出 finding 数。"""
    if not settings.nuclei_community_line:
        logger.info("ℹ️ [Nuclei社区线] 已关闭（NUCLEI_COMMUNITY_LINE=false）")
        return 0
    try:
        from vulnclaw.modules.vuln_scanner import run_nuclei_community_line, verify_nuclei_with_ai_async
        severity = str(settings.nuclei_line_severity or "critical,high")
        timeout = int(settings.nuclei_line_timeout or 180)
        budget = int(settings.nuclei_line_endpoint_budget or 0)
        min_tpl = int(settings.nuclei_line_min_templates or 300)
        logger.info("🧬 [Nuclei社区线] 通用检测外置：模板扫描启动（社区检测线）")
        results = await run_nuclei_community_line(
            self.target, self._recon_brief or {},
            severity=severity, timeout=timeout, budget=budget, min_templates=min_tpl,
        )
        if not results:
            logger.info("ℹ️ [Nuclei社区线] 无候选产出（模板健康失败或零命中，fail-closed）")
            return 0
        verified = await verify_nuclei_with_ai_async(results, self.target)
        made = 0
        for item in verified:
            if item.get("ai_verdict") != "真实漏洞":
                continue
            ftype = f"Nuclei社区: {item.get('template') or item.get('info') or '未知'}"
            if any(f.get('type') == ftype and f.get('url') == item.get('url', self.target)
                   for f in getattr(self, "findings", [])):
                continue
            self._add_finding({
                "type": ftype,
                "severity": item.get("severity", "High"),
                "evidence": str(item.get("matched") or "")[:300],
                "url": item.get("url", self.target),
                "parameter": "",
                "source": "nuclei_community",
                "template_id": item.get("template", ""),
                "line_target": item.get("line_target", self.target),
                "confidence": item.get("confidence", "中"),
                "ai_reason": item.get("ai_reason", ""),
            })
            self._nuclei_findings = getattr(self, "_nuclei_findings", 0) + 1
            made += 1
        logger.info(f"🧬 [Nuclei社区线] 完成：{len(verified)} 候选 → {made} 条真实漏洞入报告")
        return made
    except Exception as e:  # noqa: BLE001 - 社区线异常不阻断 extras
        logger.warning(f"⚠️ [Nuclei社区线] 异常（fail-closed 跳过）: {e}")
        return 0


async def _check_default_creds(self):
    try:
        from vulnclaw.modules.vuln_scanner import check_default_credentials
        logger.info("📬 [默认凭证] 检查...")
        creds = await check_default_credentials(
            self.target,
            self.session,
            self._recon_brief.get("tech_stack", []),
            timeout=10,
            max_attempts=settings.taskgen_max_attempts
        )
        for c in creds:
            self._add_finding(c)
            self._cred_findings += 1
        logger.info(f"   Found {len(creds)} default credentials")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ 默认凭证检查失败: {e}")
async def _enqueue_subdomain_tasks(
    self, _sub_targets, _sub_engines, _scheme: str,
    tasks_added: int, _total_cap: int,
) -> int:
    """把「子域 × 全局引擎」的任务入队，**返回本段实际入队数**。

    2026-10-09 修缺陷 D 时**从 `_generate_tasks` 里提取出来**，原因：
    原先那段循环 + 日志埋在 `_generate_tasks`（跨 :879-:1813 共 **934 行**）内部，
    单测**无法直接调用** ⇒ 守卫只能做 AST 断言 ⇒ 而 AST 断言只证明
    「增量表达式被写出来了」，**不证明「日志用了它」**
    （DSH 变异 M-D*：保留 `_actual` 赋值、只把日志换回 `{_planned}` ⇒ SURVIVED）。
    ⇒ 提取成独立方法后，守卫可以**真调它并捕获 logger 输出**（`tests/test_defect_d_subdomain_task_log.py`）。

    ⚠️ `tasks_added` 是**全程累加**的（`_generate_tasks:1083` 初始化，
       参数级派生任务等都在加它）⇒ 本方法返回**增量**，绝不能返回累计值。
    """
    _sub_before = tasks_added
    for _st in _sub_targets:
        _sub_url = f"{_scheme}://{_st}/"
        for _eng in _sub_engines:
            if _total_cap and tasks_added >= _total_cap:
                logger.warning(f"   [任务上限] 已达 max_total_tasks={_total_cap}，子域任务截断")
                break
            _sd_task = {
                "type": "global_scan",
                "engine": _eng,
                "target": _sub_url,
                "priority": 5,
                "source": "subdomain",
            }
            if _eng == "info_leak":
                _sd_task["max_paths"] = 40  # 子域目录爆破预算收敛（主目标 150）
            await self.task_queue.add_task(_sd_task, priority=5)
            tasks_added += 1
        if _total_cap and tasks_added >= _total_cap:
            break
    if _sub_targets:
        # ⚠️ 2026-10-09 修缺陷 D：原先这里报的是**计划积**
        #   `len(_sub_targets) * len(_sub_engines)`，而上面已经 warning
        #   "子域任务截断" ⇒ **两条日志口径打架**（warning 说截了 / info 仍报满分积）
        #   ⇒ 读者只看总结 info（滚屏时 warning 早滚过去了）⇒ 被误导。
        #   （Codex 说"静默截断"不准确 —— 截断**有** warning，DSH 因此降一档；
        #     但"计数与事实不符"仍要修。）
        _planned = len(_sub_targets) * len(_sub_engines)
        _actual = tasks_added - _sub_before
        _trunc = "（截断）" if _actual < _planned else ""
        logger.info(
            f"   🌐 [子域任务] {len(_sub_targets)} 个子域 × {len(_sub_engines)} 个全局引擎"
            f" → 计划 {_planned} 个，实际入队 {_actual} 个{_trunc}"
            + (f"（上限 max_total_tasks={_total_cap}）" if _trunc and _total_cap else "")
        )
    return tasks_added - _sub_before


async def _generate_tasks(self):
    logger.info("🔎 [总指挥] 生成任务...")
    # 任务膨胀控制（2026-09-06 第1点）：生成侧总上限，超出截断端点级/参数挖掘尾部，
    # 保留参数级/api/js/global 核心与 B 段前部高价值端点。0=不限制（兼容旧行为）。
    _total_cap = int(settings.max_total_tasks or 0)
    # 分段预算（2026-09-07 大站修复）：端点级(B)独立额度，不被参数级/参数挖掘挤爆。
    # 大站爬出的真实端点必须获得检测机会：B 额度 = max(全局上限, 端点量×单端点引擎数×2)，
    # 防爆上限 2000（仍受 max_scan_time 与任务消费自然收敛）。参数级/参数挖掘保持全局口径。
    _crawled_n = len(self._recon_brief.get("crawled_endpoints", []) or [])
    # 端点级每端点≈1 个 bundle 任务：额度跟随端点量×2 余量，封顶 5000（极端大站）。
    # 防爆由队列水位与 scan 阶段预算自然收敛兜底，不再虚高按 12 倍估算。
    _cap_b = (max(_total_cap, min(5000, max(200, _crawled_n * 2)))
              if (_total_cap and _crawled_n) else 0)
    if _total_cap:
        logger.info(f"   [任务上限] max_total_tasks={_total_cap}（端点级独立额度={_cap_b or '不限'}，端点候选={_crawled_n}）")
    burp_params = self._recon_brief.get("burp_params", [])
    all_params = list(set(
        self._recon_brief.get("url_params", [])
        + self._recon_brief.get("forms", [])
        + burp_params
    ))
    if not all_params:
        all_params = ["id", "page", "user", "file", "q", "s", "cat", "product", "order", "view"]
    all_params = cap(all_params, settings.max_url_params)
    # 2026-09-22：参数名卫生闸门（**第三个来源**）——url_params/forms/burp_params 是参数级
    # 主循环的直接来源，此前未过闸门（前两处闸门分别落在 _params_from_endpoint_query 与
    # phases_recon.backfill_param_mining），实测队列里仍有 ~19% 的参数是模板片段
    # （`<%- id %>`）或 HTML 实体残留（`amp;xxx`）。每个垃圾参数 = 一个任务 × 90s 超时
    # ⇒ 纯白烧且必然误报。兜底：全被判非法时退化回默认字典，保持"无参数不空转"语义。
    from vulnclaw.core.utils import normalize_param_name as _npn
    _pp_before = len(all_params)
    _pp_clean: List[str] = []
    _pp_seen: set = set()
    for _p in all_params:
        _c = _npn(str(_p or ""))
        if not _c or _c in _pp_seen:
            continue
        _pp_seen.add(_c)
        _pp_clean.append(_c)
    if len(_pp_clean) != _pp_before:
        logger.info(
            f"   🧹 [参数闸门] 参数级候选 {_pp_before} → {len(_pp_clean)}"
            f"（剔除 {_pp_before - len(_pp_clean)} 个模板片段/非法参数名）"
        )
    if _pp_clean:
        all_params = _pp_clean
    elif _pp_before:
        all_params = ["id", "page", "user", "file", "q", "s", "cat", "product", "order", "view"]
    # A3.2: 目标画像增量——加载上次画像，未变资产相关任务不入队（只测变化面）
    # 兜底默认实现：增量关闭/画像不可用时，任何资产一律视为“已变化”→ 全量不跳过。
    def _a32_never_unchanged(*_args, **_kwargs):
        return False

    generic_asset_unchanged = _a32_never_unchanged
    crawl_asset_unchanged = _a32_never_unchanged
    _a32_prev = None
    _a32_assets = {}
    _a32_target_unchanged = False
    self._a32_skipped = 0
    if settings.incremental_scan:
        try:
            from vulnclaw.core_modules.asset_profile import (
                crawl_asset_unchanged as crawl_asset_unchanged,
            )
            from vulnclaw.core_modules.asset_profile import (
                generic_asset_unchanged as generic_asset_unchanged,
            )
            from vulnclaw.core_modules.asset_profile import (
                load_prev_profile,
                profile_expired,
                surface_fp,
            )
            _a32_prev = load_prev_profile(self.target)
            if _a32_prev and not profile_expired(
                _a32_prev, float(settings.asset_profile_ttl_hours)
            ):
                _a32_assets = _a32_prev.get("assets") or {}
                _a32_target_unchanged = _a32_prev.get("surface_fp") == surface_fp(self._recon_brief)
                if _a32_target_unchanged:
                    logger.info("   [A3.2] 目标表面指纹与上次画像一致 → 参数级任务全部跳过（只测变化面）")
        except Exception as _a32_exc:  # noqa: BLE001
            logger.debug(f"   [A3.2] 画像加载失败（本次全量扫描）: {_a32_exc}")
    tech_stack = self._recon_brief.get("tech_stack", [])
    tech_lower = ' '.join(tech_stack).lower()
    engine_priority = {
        "sqli": 10 if any(t in tech_lower for t in ['php', 'java', 'python', 'asp.net']) else 8,
        "xss": 9,
        "lfi": 9 if 'php' in tech_lower else 7,
        "rfi": 8 if 'php' in tech_lower else 6,
        "cmdi": 8,
        "nosql": 7 if 'node' in tech_lower or 'java' in tech_lower else 5,
        "ssti": 8 if any(t in tech_lower for t in ['python', 'java', 'php']) else 6,
        "ssrf": 7,
        "xxe": 8 if 'java' in tech_lower else 6,
        "idor": 8,
        "jwt": 7,
        "oauth": 7,
        "graphql": 7 if '/graphql' in str(self._recon_brief.get('apis', [])) else 5,
        "file_upload": 8,
        "el_injection": 8 if 'java' in tech_lower else 6,
        "hpp": 7,
        "cors": 6,
        "security_headers": 5,
        "race_condition": 7,
        "open_redirect": 7,
        "crlf": 6,
        "ldap": 6,
        "host_header": 6,
        "info_leak": 7,
        "business_logic": 8,
        "cache_poison": 5,
        "session": 5,
        "deserialization": 7,
        "dotnet_deserialization": 6 if 'dotnet' in tech_lower or 'asp.net' in tech_lower else 4,
        "container_security": 5,
        "websocket_security": 6,
        "api_security": 6,
        "api_version": 5,
        "xpath_injection": 7 if any(t in tech_lower for t in ["xml", "java", "php"]) else 5,
        "ssi_injection": 7 if "apache" in tech_lower or "php" in tech_lower else 5,
        "prototype_pollution": 6 if ("node" in tech_lower or "express" in tech_lower) else 4,
        "csrf": 7,
        "web_cache_deception": 6,
        "jsonp_hijacking": 5,
        "log4shell": 8 if any(t in tech_lower for t in ["java", "log4j"]) else 5,
        "fastjson_deserialization": 8 if "java" in tech_lower else 4,
        "struts2_ognl": 7 if any(t in tech_lower for t in ["java", "struts"]) else 4,
        "spring4shell": 7 if "spring" in tech_lower or "java" in tech_lower else 4,
        "view_state": 6 if any(t in tech_lower for t in ["dotnet", "asp.net", "iis"]) else 4,
        "spring_actuator": 7 if "spring" in tech_lower or "java" in tech_lower else 5,
        "source_code_leak": 6,
        "auth_enumeration": 6,
        "shiro_rememberme": 6 if ("shiro" in tech_lower or "java" in tech_lower) else 4,
        "spring_cloud_gateway": 8 if ("spring" in tech_lower or "gateway" in tech_lower) else 4,
        "container_platform_exposure": 5,
        "admin_console_exposure": 6 if any(t in tech_lower for t in ["java","tomcat","jboss","weblogic","jenkins"]) else 4,
        "backup_file_leak": 6,
        "swagger_api_doc": 7 if "/api" in str(self._recon_brief.get('apis', [])) else 5,
        # 合并去重: graphql_introspection 为 graphql 引擎端点级内省探测的子集, 由 graphql 统一承接(见 net_engines.py GraphQLEngine.scan)
        "prometheus_metrics": 6 if ("spring" in tech_lower or "go" in tech_lower) else 4,
        "rate_limit": 5,
        "verb_tampering": 5,
        # 深藏/复杂/解析分歧三引擎（参数级）
        "deep_chimera": 7,
        "state_chain": 6,
        "parsing_shadow": 6,
    }
    # SP27: 指令重点(focus)提升对应引擎优先级（--instruction 直写账号密码时可顺带指定重点）
    _ins_ctx = settings.instruction_context
    if _ins_ctx:
        if _ins_ctx.focus:
            _fc = " ".join(str(x).lower() for x in _ins_ctx.focus)
            _focus_map = {
                "sql": "sqli", "注入": "sqli", "xss": "xss", "跨站": "xss",
                "越权": "idor", "bolt": "idor", "auth": "auth_enumeration",
                "登录": "auth_enumeration", "session": "session", "会话": "session",
                "csrf": "csrf", "上传": "file_upload", "upload": "file_upload",
                "ssti": "ssti", "ssrf": "ssrf", "文件": "lfi", "lfi": "lfi",
                "xml": "xxe", "api": "api_security", "graphql": "graphql",
                "cors": "cors", "重定向": "open_redirect", "redirect": "open_redirect",
            }
            for _kw, _eng in _focus_map.items():
                if _kw in _fc and _eng in engine_priority:
                    engine_priority[_eng] = min(10, engine_priority[_eng] + 4)
                    logger.info(f"   [SP27] 指令重点命中「{_kw}」→ {_eng} 优先级提高至 {engine_priority[_eng]}")
        if _ins_ctx.exclude:
            logger.info(f"   [SP27] 指令排除项（消费端过滤）: {_ins_ctx.exclude}")
        if _ins_ctx.has_credentials and len(_ins_ctx.accounts) > 1:
            logger.info(f"   [SP27] 多角色凭据就绪（IDOR/越权引擎将使用多角色会话）: {_ins_ctx.masked_summary}")
    # P4-1: 情报驱动 —— 按 Shodan/Censys 标记的服务类型与开放端口提升对应引擎优先级
    intel = self._recon_brief.get("intel") or {}
    intel_hints = [str(h).lower() for h in (intel.get("service_hints") or [])]
    intel_ports = set(intel.get("ports") or [])
    intel_vuln_count = len(intel.get("vulns") or [])
    if settings.tci_adaptive_planning and (intel_hints or intel_ports):
        def _bump(engine: str, delta: int, cap: int = 10) -> None:
            engine_priority[engine] = min(cap, engine_priority.get(engine, 5) + delta)
        if intel_ports & {3306, 5432, 1433, 1521, 27017} or any(
            h in ("mysql", "postgresql", "mssql", "mongodb", "oracle") for h in intel_hints
        ):
            _bump("sqli", 3); _bump("nosql", 2)  # noqa: E702 - 保持单行紧凑写法
        if any(h in ("java", "tomcat", "spring", "weblogic", "jboss", "jenkins", "elasticsearch") for h in intel_hints):
            _bump("el_injection", 3); _bump("xxe", 2); _bump("deserialization", 2)  # noqa: E702 - 保持单行紧凑写法
        if any(h in ("redis", "memcached", "elasticsearch") for h in intel_hints):
            _bump("ssrf", 3)
        if any(h in ("php", "apache", "nginx", "wordpress", "joomla", "drupal") for h in intel_hints):
            _bump("lfi", 2); _bump("rfi", 2)  # noqa: E702 - 保持单行紧凑写法
        if any(h in ("iis", "asp", "aspx", "dotnet") for h in intel_hints):
            _bump("dotnet_deserialization", 3)
        if 6379 in intel_ports or 11211 in intel_ports:
            _bump("ssrf", 3)
        if 22 in intel_ports or 21 in intel_ports:
            _bump("info_leak", 2)
        if intel_vuln_count > 0:
            # 目标存在历史 CVE → 专项校验类引擎整体加权
            for _eng in ("sqli", "cmdi", "deserialization", "file_upload", "ssrf"):
                _bump(_eng, 1)
        logger.info(
            f"🌐 [情报] 引擎优先级已按情报调整: ports={sorted(intel_ports)[:8]} "
            f"hints={intel_hints[:8]} CVE={intel_vuln_count}"
        )
    # P6-2: AI 战术预判（glm-4-flash，免费）—— 侦察信息喂 AI，微调 skip/boost 引擎
    await self._ai_tactical_assessment(engine_priority)
    business_param_keywords = ["amount", "price", "total", "role", "status", "order", "coupon", "ids", "admin"]
    tasks_added = 0
    # Z1.2（=D2.4）：情报驱动——指纹组件命中 CVE 索引 → 生成高危 CVE 专项任务（数据腿闭环）
    # 索引：thirdparty/nuclei-templates/cve_index（Z1.1）；只取 critical/high，限定条数。
    try:
        cve_task = await self._gen_cve_task()
        if cve_task:
            await self.task_queue.add_task(cve_task, cve_task.get("priority", 10))
            tasks_added += 1
    except Exception as e:  # noqa: BLE001
        logger.debug(f"[CVE任务] 生成异常（不影响主流程）: {e}")
    enable_engine_bundle = os.getenv("ENABLE_ENGINE_BUNDLE", "true").lower() != "false"
    parameter_tasks = 0
    batch_pending = []  # P1-4: BatchProcessor 收集同参数多引擎任务
    # 覆盖率优化：原先每参数固定取静态优先级 top-3，第 4 名之后的引擎永远不执行。
    # 现改为 top-3 核心引擎 + 按参数序号轮换 N 个次优引擎（rotation），
    # N 由「剩余引擎数 / 参数数」动态推导（见下方轮换逻辑），
    # 使参数量少的站点也能在本次扫描内覆盖到尾部引擎。
    rotation_offset = 0
    self._rotation_offset = 0
    # 覆盖兜底：记录本轮已被任务覆盖的引擎，参数循环结束后补齐未覆盖引擎
    # （参数少时 top3+轮换轮不完尾部引擎，实测 8766 靶机 67/81 引擎 never_ran）。
    covered_engines = set()
    # B: 业务流建模/竞争条件总开关——关闭时从引擎池移除 business_logic/race_condition
    if not settings.business_flow_modeling:
        engine_priority.pop("business_logic", None)
        engine_priority.pop("race_condition", None)
    # 2026-09-24：扫描模式引擎白名单收口 —— profile.engines 此前只影响成本估算/预算/深度，
    # 而参数级池是上面的硬编码字典 ⇒ --profile X 照样全量跑（实测 burp-led 下
    # ssti/crlf/el_injection 全在执行）。在所有派生路径之前按白名单一次性裁掉池外引擎；
    # 下方轮换/爬虫补测/参数挖掘/覆盖兜底均以本池为唯一来源，一处收口全局生效。
    _prof_allow = engine_allowlist_for(self)
    if _prof_allow is not None:
        _dropped = sorted(set(engine_priority) - _prof_allow)
        engine_priority = {k: v for k, v in engine_priority.items() if k in _prof_allow}
        logger.info(
            f"   [模式] 引擎白名单生效：参数级池保留 {len(engine_priority)} 个，裁掉 {_dropped}"
        )
    for param in all_params:
        if _a32_target_unchanged:
            self._a32_skipped += 1
            continue
        skip, reason = self.local_filter.should_skip(self.target, param, "", 0)
        if skip:
            logger.debug(f"   [skip] 跳过参数 {param}: {reason}")
            continue
        if _is_credential_param(param):
            logger.debug(f"   [skip] 凭据类参数不进通用注入队列: {param}")
            continue
        is_business = any(kw in param.lower() for kw in business_param_keywords)
        engine_scores = []
        # 先验校准：账本历史确认经验命中的引擎优先 +1（进程内缓存，零重复 I/O）
        _boosted = _ledger_boosted_engines(list(engine_priority.keys()))
        for engine_name, base_priority in engine_priority.items():
            priority = base_priority
            if is_business and engine_name == "business_logic":
                priority = 10
            if settings.tci_adaptive_planning:
                if 'java' in tech_lower and engine_name in ['el_injection', 'xxe']:
                    priority += 2
                if 'php' in tech_lower and engine_name in ['lfi', 'ssti']:
                    priority += 2
                if 'python' in tech_lower and engine_name == 'ssti':
                    priority += 2
            if engine_name in _boosted:
                priority = min(10, priority + 1)
            engine_scores.append((engine_name, priority))
        engine_scores.sort(key=lambda x: x[1], reverse=True)
        top_engines = engine_scores[:3]
        # P0：轮换步长动态化——每参数额外带 k 个次优引擎，
        # k = ceil(剩余引擎数 / 参数数)，上限 max_extra_engines_per_param（默认 3）。
        # 旧实现固定 +1：参数级引擎池已达 59 个，需要 56 个参数才轮得完，
        # 参数量少的站点尾部引擎永远拿不到执行机会。
        remaining_engines = engine_scores[3:]
        selected_engines = [engine_name for engine_name, _ in top_engines]
        if remaining_engines:
            _remain_n = len(remaining_engines)
            _params_n = max(1, len(all_params))
            _max_extra = int(settings.max_extra_engines_per_param or 3)
            _k = max(1, min(_max_extra, -(-_remain_n // _params_n)))  # ceil 除法
            for _i in range(_k):
                _eng = remaining_engines[(rotation_offset + _i) % _remain_n][0]
                if _eng not in selected_engines:
                    selected_engines.append(_eng)
            rotation_offset += _k
        covered_engines.update(selected_engines)
        # 工作流10：模式指定的 payload 深度优先（bundle 内取各引擎最大值，绝不削弱任一引擎）
        _prof_depth = int(getattr(self, "scan_payload_depth", 0) or 0)
        if _prof_depth > 0:
            _depth_map = getattr(self, "scan_payload_depth_map", {}) or {}
            _payload_limit = max(
                (_depth_map.get(_e, _prof_depth) for _e in selected_engines),
                default=_prof_depth,
            )
        else:
            _payload_limit = 12 if is_business else 10
        task_data = {
                "type": "engine_bundle",
                "engines": selected_engines,
                "target": self.target,
                "param": param,
                "priority": top_engines[0][1],
                "payload_limit": _payload_limit,
                "created_at": time.time(),
        }
        if not enable_engine_bundle:
            for engine_name in selected_engines:
                single_task = {
                    **task_data,
                    "type": "engine_check",
                    "engine": engine_name,
                }
                # P1-4: BatchProcessor 合并同参数多引擎任务（一次 AI 调用判定）
                batch_pending.append(single_task)
                tasks_added += 1
        else:
            await self.task_queue.add_task(task_data, top_engines[0][1])
            tasks_added += 1
        parameter_tasks += 1
    # 覆盖缺口兜底：为参数循环未覆盖到的引擎补一组低优先级任务，
    # 保证引擎池在本轮至少各执行一次（否则尾部引擎永远 ran=0，覆盖率统计长期失真）。
    # 目标表面未变化（A3.2 增量）时同样跳过，维持"只测变化面"语义。
    if not _a32_target_unchanged:
        # 引擎池 = engine_priority（参数级调度池）+ 全量注册引擎。
        # 后者是关键：idor_dual_session / metamorphic / sequence_chain / exposure_fingerprint
        # 等引擎不进参数级轮换，却照样被 coverage 计进 never_ran（实测 8090 目标 66 个
        # never_ran 主要来自这批池外引擎），只补 engine_priority 压根降不下来。
        _pool = _coverage_fallback_pool(engine_priority, getattr(self, "engines", None))
        _pool.discard("")
        uncovered = [e for e in sorted(_pool) if e not in covered_engines]
        # 默认 20：小目标上无条件补满会让请求量翻倍（保守优先，需要全量补齐时设 0）
        _fb_max = int(settings.coverage_fallback_max or 0)
        if _fb_max:
            uncovered = uncovered[:_fb_max]
        if uncovered:
            _fb_param = all_params[0] if all_params else "id"
            _fb_chunk = max(1, int(settings.coverage_fallback_chunk or 4))
            _fb_added = 0
            for _i in range(0, len(uncovered), _fb_chunk):
                _grp = uncovered[_i:_i + _fb_chunk]
                # 优先级压到最低档（≤3）：兜底语义是"队列空闲时才跑"，
                # 不能挤占参数挖掘/核心引擎任务（实测会顶掉 param_mining 调度位）。
                _pri = min(3, min(engine_priority.get(e, 5) for e in _grp))
                if enable_engine_bundle:
                    await self.task_queue.add_task({
                        "type": "engine_bundle",
                        "engines": _grp,
                        "target": self.target,
                        "param": _fb_param,
                        "priority": _pri,
                        "payload_limit": 8,
                        "coverage_fallback": True,
                        "created_at": time.time(),
                    }, _pri)
                else:
                    for _e in _grp:
                        batch_pending.append({
                            "type": "engine_check",
                            "engine": _e,
                            "target": self.target,
                            "param": _fb_param,
                            "priority": _pri,
                            "payload_limit": 8,
                            "coverage_fallback": True,
                            "created_at": time.time(),
                        })
                tasks_added += 1
                _fb_added += 1
            logger.info(
                f"   🧩 [覆盖兜底] 补齐 {len(uncovered)} 个未覆盖引擎（{_fb_added} 个任务）: "
                f"{uncovered[:10]}{' ...' if len(uncovered) > 10 else ''}"
            )
    if enable_engine_bundle:
        original_count = parameter_tasks * 3
        saved = ((original_count - parameter_tasks) / original_count * 100) if original_count else 0
        logger.info(f"   📊 Bundle 模式: 生成 {parameter_tasks} 个引擎任务（原 {original_count} 个），AI 调用预计节省 {saved:.0f}%")
    else:
        logger.info("   Bundle mode disabled; falling back to individual engine tasks")
    # P1-4: BatchProcessor 接线——同参数多引擎任务合并为批量任务（一次 AI 调用判定）
    if batch_pending:
        bp = self.batch_processor
        if bp is None:
            bp = BatchProcessor(max_batch_size=5)
            self.batch_processor = bp
        merged = bp.merge_tasks(batch_pending)
        saved_n = bp.get_stats().get("api_calls_saved", 0)
        for t in merged:
            await self.task_queue.add_task(t, t.get("priority", 5))
        logger.info(f"📦 [Batch] 合并 {len(batch_pending)} 个单引擎任务 → {len(merged)} 个（节省 {saved_n} 次 AI 调用）")
        logger.info(f"   ✅生成 {tasks_added} 个参数级派生任务")
    static_skipped = 0
    _pm_foreign = 0
    for api in cap(self._recon_brief.get("apis", []), settings.max_api_endpoints):
        if _a32_target_unchanged or generic_asset_unchanged(_a32_assets, "api", api):
            self._a32_skipped += 1
            continue
        if _is_static_resource_url(api):
            static_skipped += 1
            continue
        if api.startswith('/'):
            full_api = self.target.rstrip('/') + api
            if not _scope_allowed(full_api):
                continue  # 2026-09-22：越界域在 taskgen 拦截（修复3）
            task_data = {
                "type": "api_check",
                "engine": "graphql" if '/graphql' in api else "sqli",
                "target": full_api,
                "param": "query",
                "priority": 8,
                "payload_limit": 10,
                "created_at": time.time()
            }
            _signed = _signer_augment(full_api)
            if _signed:
                task_data["signed_url"] = _signed
            await self.task_queue.add_task(task_data, 8)
            tasks_added += 1
    # 跨来源端点去重（缺口1，2026-09-19）：js_endpoints 与 crawled_endpoints 常含同一 URL
    # （SPA 典型）→ 此前两循环各扫一次。做法：先对 JS 端点做一遍轻量预扫描，得到
    # 「归一化 target -> JS 侧推得的参数名」提示表；JS 任务本身**延迟**到爬虫循环之后入队，
    # 以便用「爬虫侧实际覆盖到的 target」判去重（爬虫侧无参时用提示表补全参数，参数不丢）。
    _js_pending: List[tuple] = []   # (task_data, 归一化 target, priority)
    _js_param_hints: dict = {}      # 归一化 target -> set(参数名)
    _crawl_norms: set = set()       # 爬虫侧**实际产出任务**的归一化 target
    for _js_api in cap(self._recon_brief.get("js_endpoints", []), settings.max_js_endpoints):
        if not isinstance(_js_api, str) or not _js_api:
            continue
        if _js_api.startswith('http'):
            _jscan_url = _js_api
        elif _js_api.startswith('/'):
            _jscan_url = self.target.rstrip('/') + _js_api
        else:
            continue
        if _is_static_resource_url(_jscan_url):
            continue
        if not _scope_allowed(_jscan_url):
            continue  # 2026-09-22：越界域在 taskgen 拦截（修复3），不再白烧队列位
        _jscan_norm = _normalize_endpoint_target(_jscan_url.split('?')[0])
        if not _jscan_norm:
            continue
        _js_param_hints.setdefault(_jscan_norm, set()).update(
            _p for _p in _params_from_endpoint_query(_jscan_url) if _p
        )
    for js_api in cap(self._recon_brief.get("js_endpoints", []), settings.max_js_endpoints):
        if not isinstance(js_api, str) or not js_api:
            continue
        if _a32_target_unchanged or generic_asset_unchanged(_a32_assets, "js", js_api):
            self._a32_skipped += 1
            continue
        if js_api.startswith('http'):
            full_api = js_api
        elif js_api.startswith('/'):
            full_api = self.target.rstrip('/') + js_api
        else:
            continue
        if _is_static_resource_url(full_api):
            static_skipped += 1
            continue
        if not _scope_allowed(full_api):
            continue  # 2026-09-22：越界域在 taskgen 拦截（修复3）
        # 从端点自身 query 派生参数（修复 /xss?s=hello 的 s 永不被探测）；无 query 退化为 id
        _jparams = _params_from_endpoint_query(full_api)
        _jtarget = full_api.split('?')[0]
        _jnorm = _normalize_endpoint_target(_jtarget)
        _jl = full_api.lower()
        if '/api' in _jl or '/graphql' in _jl or re.search(r'/sqli|/sql|/inject', _jl):
            _jengine = "sqli"
        elif re.search(r'/xss|csp|/reflect', _jl):
            _jengine = "xss"
        else:
            _jengine = "xss"
        for _jp in cap(_jparams, settings.max_test_params_per_endpoint):
            if _is_credential_param(_jp):
                continue
            task_data = {
                "type": "api_check",
                "engine": _jengine,
                "target": _jtarget,
                "param": _jp,
                "priority": 7,
                "payload_limit": 8,
                "created_at": time.time()
            }
            _signed = _signer_augment(_jtarget)
            if _signed:
                task_data["signed_url"] = _signed
            _js_pending.append((task_data, _jnorm, 7))
    # B: 同源链接爬虫发现的端点 → 喂进引擎循环（target=端点URL，param=端点自带参数）
    _crawled = self._recon_brief.get("crawled_endpoints", []) or []
    if not _crawled:
        # 检出率排查（2026-09-06）：recon 同源爬虫在真扫环境曾静默返回空（共享会话状态
        # 干扰，独立会话正常），导致端点级 bundle 整段缺失（/nosql /deser 漏检）。
        # 防御：此处用独立裸会话补爬一次，绕开 recon 侧会话状态；失败不阻断任务生成。
        logger.warning("   [TaskGen] crawled_endpoints 为空——使用独立裸会话补爬一次")
        try:
            from vulnclaw.modules.recon import crawl_same_origin as _cso
            import aiohttp as _aio
            async with _aio.ClientSession() as _bare:
                _c2 = await _cso(
                    self.target, session=_bare, max_depth=2, max_urls=80, render=False,
                    crawl_hash_routing=settings.crawl_hash_routing,
                    crawl_websocket=settings.crawl_websocket,
                    ws_endpoints=set(),
                )
            if _c2:
                _crawled = [{"url": u, "params": sorted(p)} for u, p in _c2.items()]
                # 见 docs/records/incidents/2026-09-21-burp-endpoint-pool-overwrite.md —— 原为**整体赋值**回填，会把 Burp 历史吸收（recon 阶段）已入池的端点整个覆盖掉。改为合并回填。
                _before_n = len(self._recon_brief.get("crawled_endpoints") or [])
                self._recon_brief["crawled_endpoints"] = merge_endpoints(
                    self._recon_brief.get("crawled_endpoints"), _crawled)
                logger.info(
                    f"   [TaskGen] 裸会话补爬成功: {len(_crawled)} 个端点已入端点级任务流"
                    f"（端点池 {_before_n} → {len(self._recon_brief['crawled_endpoints'])}）")
        except Exception as _ce:  # noqa: BLE001
            logger.warning(f"   [TaskGen] 裸会话补爬失败（继续无端点级任务）: {_ce}")
    # 2026-09-22（用户质疑"爬虫是否爬了大量相似信息 / 这怎么处理"）：**同内容端点折叠**。
    # 端点池只做 URL 级去重（crawl_key/endpoint_key），而实测本站大量路径返回**同一份
    # SPA 骨架**（catch-all 基线即实证：不同路径响应逐字节一致）⇒ 对每个端点都跑
    # 85 个引擎 = 对同一 body 重复检测。规则（保守）：
    #   · 只归并**指纹完全一致**（body sha256 相同）的端点；
    #   · 每组的**代表端点仍跑全量引擎**；
    #   · 非代表端点**降级**为 `_HEADER_ONLY_ENGINES`（头部/协议类，与 body 无关）；
    #   · 取不到指纹（非 200/非 HTML/超时）的端点**不折叠**（fail-open）。
    _fold_to_rep: dict = {}
    try:
        if bool(int(settings.content_fold_enable or 0)):
            from vulnclaw.core.catch_all import (
                fingerprint_urls, fold_plan, same_content_groups,
            )
            _urls_for_fp = []
            for _it0 in cap(_crawled, settings.max_crawl_endpoints):
                _u0 = _it0.get("url") if isinstance(_it0, dict) else _it0
                if _u0:
                    _urls_for_fp.append(str(_u0).split('?')[0])
            _fp = await fingerprint_urls(
                sorted(set(_urls_for_fp)),
                session=getattr(self, "session", None),
                limit=int(settings.content_fold_probe_max or 48),
            )
            _fold_to_rep = fold_plan(same_content_groups(_fp))
            if _fold_to_rep:
                logger.info(
                    "🔬 [内容折叠] %s 个端点与其代表端点**内容完全一致** → 降级为头部级检查"
                    "（代表端点仍跑全量引擎；取不到指纹的端点不折叠）",
                    len(_fold_to_rep),
                )
    except Exception as _fe:  # noqa: BLE001 - 折叠失败绝不影响任务生成
        logger.debug(f"   [内容折叠] 跳过: {_fe}")

    for _item in cap(_crawled, settings.max_crawl_endpoints):
        _ep_url = _item.get("url") if isinstance(_item, dict) else _item
        _ep_params = _item.get("params") if isinstance(_item, dict) else None
        if not _ep_url or _is_static_resource_url(_ep_url):
            continue
        if not _scope_allowed(str(_ep_url)):
            continue  # 2026-09-22：越界域在 taskgen 拦截（修复3）
        _etarget = _ep_url.split('?')[0]  # 去掉 query，由 param 注入（避免 query 重复）
        _ep_params = [p for p in (_ep_params or []) if p and isinstance(p, str)]
        _norm = _normalize_endpoint_target(_etarget)
        if _a32_target_unchanged or crawl_asset_unchanged(_a32_assets, _ep_url, _ep_params):
            self._a32_skipped += 1
            continue
        if _norm and not _ep_params and _norm in _js_param_hints:
            # 跨来源去重前置（缺口1）：同一 target 的 JS 侧已推得参数名 → 补到爬虫侧，
            # 避免落入下面「无参端点覆盖」分支变成只发引擎映射任务（参数级检测丢失）。
            _ep_params = sorted(_js_param_hints[_norm])
            logger.debug(f"   [跨来源去重] 爬虫端点 {_etarget} 参数由 JS 侧补全: {_ep_params}")
        if not _ep_params:
            # 无参端点覆盖（线1.3）：不造默认 "id" 参数，按路径特征映射目标级引擎任务
            _el0 = _etarget.lower()
            _mapped_engine = None
            if re.search(r'/jwt', _el0):
                _mapped_engine = "jwt"
            elif re.search(r'/idor|/profile|/user|/account', _el0):
                _mapped_engine = "idor"
            elif re.search(r'/admin|/manage|/console', _el0):
                _mapped_engine = "weak_credential"
            elif re.search(r'/ssrf|/fetch|/proxy', _el0) and "ssrf" in engine_priority:
                # SSRF 型无参端点覆盖：侦察未抓到 url 参数时，补发 url 参数探测任务，
                # 由 SSRF 引擎 _is_ssrf_param 对 url 放行（防 /ssrf 整轮零任务）
                await self.task_queue.add_task({
                    "type": "engine_bundle",
                    "engines": ["ssrf"],
                    "target": _etarget,
                    "param": "url",
                    "priority": engine_priority.get("ssrf", 7),
                    "payload_limit": 10,
                    "created_at": time.time(),
                    "source": "crawl_noparam_ssrf",
                }, engine_priority.get("ssrf", 7))
                tasks_added += 1
                if _norm:
                    _crawl_norms.add(_norm)  # 该 target 已由爬虫侧覆盖 → JS 侧同 target 任务可去重
            if _mapped_engine and (_prof_allow is None or _mapped_engine in _prof_allow):
                await self.task_queue.add_task({
                    "type": "global_scan",
                    "engine": _mapped_engine,
                    "target": _etarget,
                    "priority": engine_priority.get(_mapped_engine, 8),
                    "payload_limit": 10,
                    "created_at": time.time(),
                    "source": "crawl_noparam",
                }, engine_priority.get(_mapped_engine, 8))
                tasks_added += 1
                if _norm:
                    _crawl_norms.add(_norm)
            continue
        # 2026-09-22（第五个漏点）：端点池 dict 的 params 名单直接进任务 —— 池写入侧
        # merge_endpoints 只挡模板 URL、不清洗 params 名单 ⇒ 池内历史垃圾参数名
        # （`<%- x %>` / `amp;xxx`）经 source=crawl 任务复活进队列。
        _ep_params = [
            _npn(str(_p0 or "")) for _p0 in (_ep_params or [])
        ]
        _ep_params = [_p0 for _p0 in _ep_params if _p0]
        _test_params = cap(_ep_params, settings.max_test_params_per_endpoint) or ["id"]
        _el = _etarget.lower()
        _hint = []
        if re.search(r'/sqli|/sql|/inject', _el):
            _hint.append("sqli")
        if re.search(r'/xss|csp|/reflect', _el):
            _hint.append("xss")
        if re.search(r'/upload|/file', _el):
            _hint.append("file_upload")
        if re.search(r'/lfi|/include|/path', _el):
            _hint.append("lfi")
        if re.search(r'/nosql|/mongo', _el):
            _hint.append("nosql")
        if re.search(r'/deser|/unserial', _el):
            _hint.append("deserialization")
        if re.search(r'/ssrf|/fetch|/proxy|/redirect|/download|/load|/callback', _el):
            _hint.append("ssrf")
        for _p in _test_params:
            _skip, _reason = self.local_filter.should_skip(_etarget, _p, "", 0)
            if _skip:
                continue
            if _is_credential_param(_p):
                continue
            _es = sorted(engine_priority.items(), key=lambda x: x[1], reverse=True)
            _sel = [e for e, _ in cap(_es, settings.max_engines_per_param)]
            for _h in _hint:
                if _h not in _sel and _h in engine_priority:
                    _sel.append(_h)
            _remain = [e for e, _ in _es[3:] if e not in _sel]
            if _remain:
                _sel.append(_remain[self._rotation_offset % len(_remain)])
                self._rotation_offset += 1
            # 2026-09-22：同内容端点降级 —— 非代表端点只保留"与 body 无关"的检查
            # （参数注入/反射/模板类在**相同 body** 上跑是纯重复劳动；代表端点已覆盖）。
            if _fold_to_rep.get(_etarget):
                _sel = [e for e in _sel if e in _HEADER_ONLY_ENGINES]
                if not _sel:
                    continue
            task_data = {
                "type": "engine_bundle",
                "engines": _sel,
                "target": _etarget,
                "param": _p,
                "priority": engine_priority.get(_sel[0], 8),
                "payload_limit": 10,
                "created_at": time.time(),
                "source": "crawl",
            }
            await self.task_queue.add_task(task_data, task_data["priority"])
            tasks_added += 1
            if _norm:
                _crawl_norms.add(_norm)
            if _cap_b and tasks_added >= _cap_b:
                logger.warning(f"   [任务上限] 端点级任务截断（额度 {_cap_b}，保留前序端点）")
                break
    # 跨来源端点去重 flush（缺口1）：JS 端点任务延迟至此入队——归一化 target 已被爬虫侧
    # engine_bundle（引擎面更宽，含 sqli/xss）实际覆盖者跳过，杜绝同一 URL 被
    # api_check 与 engine_bundle 两套引擎各扫一次（SPA 场景两来源大量重叠）。
    # 注：只对**真正产出任务**的爬虫 target 去重（A3.2 跳过/无参且无引擎映射/cap 截断者
    # 不计入 _crawl_norms），否则会把 JS 侧任务也一起丢掉 = 白丢覆盖。
    _js_dedup_skipped = 0
    for _js_task, _js_norm, _js_pri in _js_pending:
        if _js_norm and _js_norm in _crawl_norms:
            _js_dedup_skipped += 1
            continue
        await self.task_queue.add_task(_js_task, _js_pri)
        tasks_added += 1
    if _js_dedup_skipped:
        logger.info(
            f"   🔗 [跨来源去重] 跳过 {_js_dedup_skipped} 条 JS 端点任务"
            f"（同 URL 已由爬虫端点级 bundle 覆盖；本轮爬虫覆盖端点 {len(_crawl_norms)} 个，"
            f"JS 延迟入队 {len(_js_pending)} 条）"
        )
    # C: param_mining（B 侧 recon.py 写入的 D3.5 参数挖掘结果）-> 参数池补测
    if settings.scan_param_mining:
        _pmined = self._recon_brief.get("param_mining", []) or []
        _pm_seen = set()
        # 跨靶场隔离（先过滤后截断）：池为全局累积，仅消费与本次扫描目标同源条目，
        # 避免外域残留占满 max_param_mining 配额把真实同源条目挤掉（fail-closed）。
        _pm_scan_tgt = getattr(self, "target", "")
        _pm_kept = 0
        _pm_cap = int(settings.max_param_mining or 0)
        for _item in _pmined:
            _pu = _item.get("url") if isinstance(_item, dict) else None
            _pp = _item.get("param") if isinstance(_item, dict) else None
            if not _pu or not _pp or _is_static_resource_url(_pu):
                continue
            if not _same_origin(_pm_scan_tgt, _pu):
                _pm_foreign += 1
                continue
            if _pm_cap and _pm_kept >= _pm_cap:
                break
            _pm_kept += 1
            _pm_target = _pu.split('?')[0]
            _pm_param = str(_pp)
            # 2026-09-22（第四个漏点，消费侧）：参数池是**持久全局文件**，回灌侧闸门
            # （backfill_param_mining）只过滤新写入，池里**历史垃圾条目**（模板片段
            # `<%- year %>`、实体残留 `amp;xxx`）会经 brief.param_mining 复活进队列 ——
            # 实测本轮 attack 队列仍有 `<%- year %>` 且 🧹 日志未触发（说明 all_params
            # 干净、垃圾全从这条路径进来）。消费侧必须再过同一道闸。
            from vulnclaw.core.utils import normalize_param_name as _pm_npn
            _pm_param = _pm_npn(_pm_param)
            if not _pm_param:
                _pm_bad_n = getattr(self, "_pm_bad_n", 0) + 1
                self._pm_bad_n = _pm_bad_n
                continue
            if _a32_target_unchanged or crawl_asset_unchanged(_a32_assets, _pu, [_pm_param]):
                self._a32_skipped += 1
                continue
            if _is_credential_param(_pm_param):
                continue
            _pm_seen_key = (_pm_target, _pm_param)
            if _pm_seen_key in _pm_seen:
                continue  # SP15.2 消费侧去重：同端点同参数只补测一次，防重复检测费钱
            _pm_seen.add(_pm_seen_key)
            _es = sorted(engine_priority.items(), key=lambda x: x[1], reverse=True)
            _sel = [e for e, _ in cap(_es, settings.max_engines_per_param)]
            task_data = {
                "type": "engine_bundle",
                "engines": _sel,
                "target": _pm_target,
                "param": _pm_param,
                "priority": engine_priority.get(_sel[0], 8),
                "payload_limit": 10,
                "created_at": time.time(),
                "source": "param_mining",
                "mining_signal": str(_item.get("signal", "") or ""),
                "mining_base_len": int(_item.get("base_len", 0) or 0),
            }
            await self.task_queue.add_task(task_data, task_data["priority"])
            tasks_added += 1
            if _total_cap and tasks_added >= _total_cap:
                logger.warning(f"   [任务上限] 已达 max_total_tasks={_total_cap}，参数挖掘任务截断")
                break
    if static_skipped:
        logger.info(f"   🗑️ [静态资源过滤] 源头丢弃 {static_skipped} 个静态资源 URL")
    if _pm_foreign:
        logger.info(f"   🧭 [参数池隔离] 丢弃 {_pm_foreign} 个非本次目标（跨靶场残留）条目")
    _pm_bad_n = int(getattr(self, "_pm_bad_n", 0) or 0)
    if _pm_bad_n:
        logger.info(f"   🧹 [参数闸门·消费侧] 丢弃 {_pm_bad_n} 个模板片段/非法参数名（池内历史垃圾）")
    if self._a32_skipped:
        logger.info(
            f"   🗃️ [A3.2] 增量扫描：跳过未变资产相关任务 {self._a32_skipped} 个"
            f"（画像 TTL {settings.asset_profile_ttl_hours}h，二次扫描只测变化面）"
        )
    global_engines = [
        "api_version_diff", "request_smuggling", "http2_ws",
        "cache_poison", "info_leak", "mobile_api",
        "websocket_security", "api_version", "graphql",
        "tls_security", "dns_security", "js_library_cve",
        "mass_assignment", "weak_credential",
        "password_reset", "cloud_container_exposure", "backend_component_cve",
        "open_redirect", "cors", "idor", "jwt", "oauth",  # deserialization 改由端点级 B 段 hint 承接（避免 global 空 param 噪音任务）
        "file_upload",
        "css_exfiltration", "dns_rebinding",  # 2026-09-15 新引擎：CSS 数据外泄 / DNS rebinding TOCTOU，全局目标级调度
        "nacos_exposure", "solr_exposure", "confluence_exposure",
        "deep_chimera", "parsing_shadow", "state_chain", "llm_injection",
        "llm_agent_injection",
        # 2026-10-03 显式登记：以下 7 个原先**不在任何静态调度池**，只靠下方 P0-3 的
        # 「可达性自检自动兜底」才进目标级池 ⇒ 兜底一旦被 except 吞掉（`get_all_engines()`
        # 异常时只打 debug 日志）它们会**静默不调度**，而基准直接驱动引擎、发现不了。
        # 实测（AST 扫全仓）：87 个注册引擎里静态未入池的正是这 7 个 + `_known_unscheduled`
        # 的 2 个（graphql_introspection / symbolic_logic，由其它引擎内部承接、不独立调度）。
        # 显式登记与原兜底**结果等价**（兜底同样在白名单过滤之前入池），但不再承重。
        "dom_clobbering", "exposure_fingerprint", "subdomain_takeover",
        "metamorphic", "sequence_chain", "stored_tracker", "idor_dual_session",
        # 2026-10-09 新增：内网 / AD 枚举（ldap3 + 可选 impacket/SMB）。
        # **目标型**引擎（吃 host，`requires_artifact` 保持默认 False）⇒ 目标级调度正确。
        # 它内部 `_authorize` 要求「上界 ∧ 显式 authorities」缺一不可；而
        # `_execute_global_scan` 原先**不传 authorities** ⇒ 每轮都会被 fail-closed 拒绝
        # （零产出，却在 coverage 账本里记成"AD 能力已跑"）。已在该处同步补传
        # `authorities=_scan_authorized_hosts(self)`（实测 40/40 全局引擎 scan 均有
        # `**kwargs`，补传零风险）。⇒ 到此它才**真能被调度且真有授权输入**。
        "ad_enum",
        # 2026-10-10 新增：钓鱼域名仿冒判定（同形字 / punycode / 打字错误）。
        # **目标型**引擎（吃扫描 target 的主机名，`requires_artifact` 保持默认 False）
        # ⇒ 目标级调度正确。它是对 `core/phishing_domain.py` 的生产接线 ——
        # 该模块判定逻辑与数据齐全却**全仓零 import**（"模块是孤岛"），本行是它的
        # 第一条、也是唯一一条调度入口（`_execute_global_scan` → `engine.scan`）。
        # ⛔ 纯离线 Unicode 运算：不发 DNS/HTTP、不使用传入的 session。
        "phishing_domain",
    ]
    # P0-3：可达性自检——以 scanner 实际加载的引擎集（_ENGINE_MAP，按 name 索引）为权威，
    # 未进入任一调度池（engine_priority 参数级 / global_engines 目标级）者自动兜底入
    # 目标级池，杜绝"注册但不跑"。两个调度池 key 均为引擎 name，语义一致。
    try:
        from vulnclaw.core.scanner import get_all_engines
        _loaded = get_all_engines()  # 实际加载的引擎实例列表
        _loaded_names = {getattr(e, "name", None) or type(e).__name__ for e in _loaded}
        _param_set = set(engine_priority.keys())
        _global_set = set(global_engines)
        # 已知"有意不独立调度"的引擎，不算漏调度，
        # 排除在兜底之外，避免重复执行。例：graphql_introspection 由 graphql 引擎端点级内省承接。
        # 2026-10-09：本集合现有**两种**「有意不独立调度」的理由，逐条写在下面：
        #   ⓐ 能力由其它引擎内部承接（原义）
        #   ⓑ **样本型引擎**：调用需要本地样本路径（`requires_artifact = True`），
        #      而本文件的目标级调度一律发扫描 target（一个 URL）⇒ 拿 URL 调它们只会
        #      逐条告警 + 零产出，且在覆盖率统计里伪装成"该能力已覆盖"。
        #      ⚠️ 2026-10-09 更新（旧注释已过时）：这类引擎**现在有生产者了** ——
        #      操作者用 `--artifact` 给出本地样本路径 → `settings.artifact_paths` →
        #      本文件后面那段发射 `artifact_scan` 任务 → phases_executor 的
        #      `_execute_artifact_scan` 消费。所以它们**不是**"造好但跑不到"：
        #      它们跑得到，只是不走 URL 池而走样本池。ⓑ 的理由因此从"无生产者"
        #      改写为"生产者在样本池"——本项目要求声明与现实一致，注释过时就是假保证。
        # ⚠️ 两种理由**必须都写清**：本集合的语义是「ⓐ ∨ ⓑ」，不能靠"放进这个集合"
        #    就隐去真实原因（那正是本项目反对的"声明≠现实"）。
        # ⚠️ 移出本集合的条件是**该引擎改吃 URL**，而不是"有了生产者" ——
        #    样本型引擎永远不该进 URL 池，即使它的生产者已经存在。
        # 强制力：本集合不声明 ⇒ tests/test_engines_core.py::TestEngineSchedulingReachability
        # 直接红；「requires_artifact=True ⇒ 必须已在 _known_unscheduled」这条耦合由
        # tests/test_re_static_guard.py::test_sample_engines_are_declared_unscheduled_not_silently_dropped 钉住。
        # ⚠️ 2026-10-09 更正：本文件旧注释与 engines/base.py 旧注释都引用了
        #    `test_every_artifact_engine_is_declared_unscheduled` —— **该测试在仓库里
        #    不存在**（真名见上一行）。"注释引用不存在的守卫"本身就是假保证，已一并更正。
        _known_unscheduled = {
            "graphql_introspection", "symbolic_logic",   # ⓐ 由其它引擎内部承接
            "re_static", "mobile_static",                # ⓑ 样本型：无 URL 语义，由 artifact_scan 生产者入队
        }
        _unreached = [n for n in _loaded_names
                      if n not in _param_set and n not in _global_set
                      and n not in _known_unscheduled]
        if _unreached:
            logger.warning(
                f"[engines] {len(_unreached)} 个引擎已注册但未入任何调度池，"
                f"自动兜底入目标级池以保证可达: {sorted(_unreached)}"
            )
            global_engines = list(global_engines) + _unreached
    except Exception as _re_exc:  # noqa: BLE001 - 引擎集不可用时跳过自检，不影响调度
        # 2026-10-03 由 debug 提为 warning：自检被跳过意味着"兜底入池"这条保底失效
        # （未显式登记的引擎会静默不调度），属**能力静默丢失**，不能只留在 debug 里。
        logger.warning(
            "[engines] 可达性自检跳过（引擎集不可用）：%s；"
            "未显式登记的引擎将不会被自动兜底入池，请确认 engine_priority/global_engines 是否完整",
            _re_exc,
        )
    # 2026-09-24：目标级（global）引擎同样受模式白名单约束（含 _unreached 兜底入池的引擎）
    if _prof_allow is not None:
        _g_dropped = sorted(set(global_engines) - _prof_allow)
        global_engines = [e for e in global_engines if e in _prof_allow]
        if _g_dropped:
            logger.info(f"   [模式] 目标级引擎池裁掉白名单外引擎: {_g_dropped}")
    for engine_name in global_engines:
        # 修复：info_leak 扫描路径数提升至 150
        if engine_name == "info_leak":
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": engine_name,
                "target": self.target,
                "priority": 6,
                "max_paths": settings.max_paths  # 2026-10-03：150 硬编码 → settings（此前字段零消费，.env 的 MAX_PATHS 完全无效）
            }, priority=6)
        else:
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": engine_name,
                "target": self.target,
                "priority": 6
            }, priority=6)
        tasks_added += 1
    # 2026-10-09：**样本型引擎的生产者** —— 把 `--artifact` 给出的本地样本路径入队，
    # 接上此前"造好但跑不到"的 re_static / mobile_static。
    # 为什么与目标级池分开（而不是塞进 global_engines）：样本任务**不能**发 URL
    # ——这两个引擎做的是离线静态分析（PE/ELF/APK/DEX），给它一个 URL 只会逐条告警 +
    # 零产出，还让覆盖率统计误以为"该能力已覆盖"。所以发**独立的任务类型**
    # `artifact_scan`，由 phases_executor._execute_artifact_scan 消费（它委托
    # _execute_global_scan 完成记账/去重/账本，见那里的说明）。
    # 空列表 ⇒ 零任务、零日志噪音 ⇒ 默认行为完全不变（零回归面）。
    # ⚠️ 这里**刻意裸调模块级函数**（`_emit_artifact_tasks(self)`），不写
    # `await self._emit_artifact_tasks()` —— 理由是一条实测教训：
    # `tests/` 里有 4 个文件（test_coverage_fallback / test_param_mining_taskgen /
    # test_sp15_param_mining_e2e / test_core_imports）各自用 `_FakeSelf` 桩**直接**
    # 驱动本函数，桩上没有 `_emit_artifact_tasks` ⇒ 走绑定就 `AttributeError`。
    # 而这些桩之所以存在，正是因为 `test_core_imports.py` 记着的那起事故：
    # 「5 个测试文件都给 `_FakeSelf` 写了同名桩 ⇒ 桩永远命中，真实绑定缺失被完全遮蔽」。
    # ⇒ 结论：凡是**能裸调**的模块级函数就裸调 —— 既不为难桩（不用去补 4 处，补了
    #   还会继续遮蔽），也根本不存在"漏登记 `__all__` ⇒ AttributeError 被外层 except
    #   吞掉 ⇒ 整个任务生成静默失败"这一类风险。本函数因此**不进** `__all__`。
    tasks_added += await _emit_artifact_tasks(self)
    logger.info(f"   📋 总任务数: {tasks_added}")
    # 子域资产级任务（2026-09-07）：recon 发现的子域进入引擎任务池，弥合大站"子域零消费"漏洞。
    # 每个子域派发轻量全局引擎子集（scan 型、根路径探测）；数量按 max_subdomain_targets 分摊预算，
    # 并遵守 max_total_tasks 总上限截断（与端点级/参数挖掘段口径一致）。
    if settings.enable_subdomain_taskgen:
        # 优先消费存活资产（recon 存活探测结果），空则回退全量子域，避免打死域发探测
        _subdomains = (
            self._recon_brief.get("alive_assets")
            or self._recon_brief.get("subdomains")
            or []
        )
        if _subdomains:
            try:
                from urllib.parse import urlparse as _sup
                _main_host = (_sup(self.target).netloc or "").lower()
            except Exception:  # noqa: BLE001
                _main_host = ""
            _sub_engines = [
                "security_headers", "tls_security", "dns_security",
                "cors", "open_redirect", "api_version", "info_leak",
                "source_code_leak", "backup_file_leak", "admin_console_exposure",
                "swagger_api_doc", "cloud_container_exposure",
            ]
            _sub_targets = []
            for _sd in _subdomains:
                # 2026-09-08: alive_assets 是 dict 列表（{url,status,...}），
                # 子域收集是字符串列表；统一提取 url/host 再归一，避免 str(dict) 畸形 URL
                if isinstance(_sd, dict):
                    _h = str(_sd.get("url") or _sd.get("host") or "").strip()
                else:
                    _h = str(_sd).strip()
                _h = _h.rstrip('/')
                if '://' in _h:
                    _h = _sup(_h).netloc or _h
                if not _h:
                    continue
                _hl = _h.lower()
                # 跳过主目标自身（www 归一比较），避免对主域重复全扫
                if _main_host and (
                    _hl == _main_host
                    or _hl == (_main_host[4:] if _main_host.startswith("www.") else _main_host)
                    or _main_host == (_hl[4:] if _hl.startswith("www.") else _hl)
                ):
                    continue
                _sub_targets.append(_h)
            _sub_targets = list(dict.fromkeys(_sub_targets))  # 保序去重
            _cap_subs = int(settings.max_subdomain_targets or 0)
            if _cap_subs and len(_sub_targets) > _cap_subs:
                logger.info(
                    f"   [子域任务] 发现 {len(_sub_targets)} 个子域，按 max_subdomain_targets={_cap_subs} "
                    "取前部分（其余留待增量轮/后续补齐）"
                )
                _sub_targets = _sub_targets[:_cap_subs]
            _scheme = "https" if str(self.target).lower().startswith("https") else "http"
            # ⚠️ 2026-10-09 修缺陷 D：`tasks_added` 是**全程累加**（:1083 初始化，
            # 前面参数级派生任务等都在加它）⇒ 直接拿它当"子域任务数"会把前面的
            # 任务一起算进来 ⇒ **引入新缺陷**。故先记快照、循环后取**增量**。
            tasks_added += await self._enqueue_subdomain_tasks(
                _sub_targets, _sub_engines, _scheme, tasks_added, _total_cap)
    # S3.1c: 召回 VectorMemory 历史经验，命中高价值组合时给任务追加 memory_hint/memory_boost
    _mem_injector = getattr(self, "_inject_task_memory_hints", None)
    if _mem_injector is not None:
        await _mem_injector()
    # P3-8：三层 AI 决策（战略层）——默认关；开启时注入 strategic_priority
    _tl_injector = getattr(self, "_inject_three_layer_plan", None)
    if _tl_injector is not None:
        try:
            await _tl_injector()
        except Exception:  # noqa: BLE001 - 三层规划为增强项，绝不影响任务生成
            logger.debug("suppressed exception (three-layer audit)")

async def _ai_tactical_assessment(self, engine_priority: dict) -> None:
    """P6-2/AI 层1：AI 战术预判——侦察信息喂 glm-4-flash，微调引擎 skip/boost。

    只调低或调高引擎优先级分数，不增删引擎；任何失败（连不上/超时/解析错误）
    都静默降级回原硬编码优先级，绝不阻断任务生成。
    由扫描开关 settings.ai_tactical_assessment 控制（默认开）。
    """
    if not settings.ai_tactical_assessment:
        return
    try:
        from vulnclaw.ai.core import get_llm_client
        client = get_llm_client()
    except Exception:  # noqa: BLE001
        return  # 枚举降级：保持原优先级

    brief = self._recon_brief or {}
    tech_stack = brief.get("tech_stack", []) or []
    apis = brief.get("apis", []) or []
    crawled = brief.get("crawled_endpoints", []) or []
    params = brief.get("url_params", []) or []
    forms = brief.get("forms", []) or []
    intel = brief.get("intel") or {}
    try:
        intel_snippet = json.dumps(intel, ensure_ascii=False, default=str)[:300]
    except Exception:  # noqa: BLE001
        intel_snippet = ""
    top = json.dumps(
        dict(sorted(engine_priority.items(), key=lambda x: -x[1])[:20]),
        ensure_ascii=False,
    )
    # T12: 收口到注册表（taskgen.tactical_advisor）——逐字保留、只换引用。
    # 注册表不可用 → 回退内嵌原文（同口径渲染）；外层 except 保持"原优先级"降级。
    from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

    prompt = _rof(
        "taskgen.tactical_advisor",
        "你是渗透测试战术顾问。根据目标侦察信息，判断哪些漏洞类型值得测、哪些可跳过或浅测。\n"
        "\n"
        "【目标信息】\n"
        "- 技术栈: {tech}\n"
        "- 爬取端点: {n_crawled} 个\n"
        "- API端点: {apis}\n"
        "- URL参数: {url_params}\n"
        "- 表单: {n_forms} 个\n"
        "- 情报: {intel}\n"
        "\n"
        "【当前引擎优先级（硬编码+情报推断，前20）】\n"
        "{top}\n"
        "\n"
        "只输出JSON，不要任何其他文字：\n"
        '{"skip_engines": ["引擎名", ...], "boost_engines": {"引擎名": 9, ...}, "reasoning": "一句话理由"}\n'
        "规则：\n"
        "- skip_engines: 明确不该测的引擎（如纯静态站跳过注入类、无用户输入跳过 stored 类）\n"
        "- boost_engines: 应提权的引擎+新分数(5-10)，覆盖硬编码优先级\n"
        "- 若无法确定，返回 {}",
        tech=', '.join(str(t) for t in tech_stack[:12]) if tech_stack else '未知',
        n_crawled=len(crawled),
        apis=', '.join(str(a) for a in apis[:8]) if apis else '无',
        url_params=', '.join(str(p) for p in params[:15]) if params else '无',
        n_forms=len(forms),
        intel=intel_snippet or '无',
        top=top,
    )
    try:
        result = await asyncio.wait_for(
            client.ask(
                prompt,
                system="只输出JSON，不要任何其他文字。",
                temperature=0.1, max_tokens=300, task_type="plan",
                force_json=True,
            ),
            timeout=8.0,
        )
        text = result if isinstance(result, str) else str(result)
        data = json.loads(text.strip().lstrip("```json").rstrip("```").strip())
        skip = data.get("skip_engines", []) or []
        boost = data.get("boost_engines", {}) or {}
        reason = data.get("reasoning", "")
        # 见 docs/records/incidents/2026-09-17-ai-skip-engines-not-applied.md —— `skip_engines` 从"只降分"改为**真删**（逻辑见模块级纯函数 `_apply_ai_skip`：P0 永不删 + 跳过比例上限，便于单测）。
        _p0_guard = set()
        try:
            from vulnclaw.core.scan_profiles import PRIORITY_P0
            _p0_guard = set(PRIORITY_P0)
        except Exception:  # noqa: BLE001
            audit_suppressed()
        _skipped = _apply_ai_skip(
            engine_priority,
            skip,
            p0_guard=_p0_guard,
            max_ratio=settings.ai_skip_max_ratio,
        )
        if _skipped:
            self._ai_skipped_engines = _skipped
            logger.info(
                f"   🤖 [AI计划] 按 AI 判断跳过 {len(_skipped)} 个引擎: {_skipped}"
                f"（理由: {reason or '未给出'}）"
            )
        for eng, score in boost.items():
            if eng in engine_priority and isinstance(score, (int, float)):
                engine_priority[eng] = min(10, max(int(score), engine_priority.get(eng, 5)))
        if skip or boost:
            logger.info(
                f"🧠 [AI预判] {reason or '已按侦察信息微调'} "
                f"| skip={len(skip)} boost={len(boost)}"
            )
    except Exception as _tl_exc:  # noqa: BLE001
        logger.debug(f"🧠 [AI预判] 失败降级，保持原优先级: {type(_tl_exc).__name__}: {_tl_exc}")
        return


async def _gen_cve_task(self) -> dict | None:
    """Z1.2（=D2.4）：读 CVE 索引，按指纹组件生成高危 CVE 专项任务。

    数据腿闭环：cve_index（Z1.1）→ phases_taskgen 读索引 → nuclei 专项扫描（cve_scan）。
    只取 critical/high，且限定条数（<=12），避免把整个 CVE 库拉进扫描。
    索引缺失/不可用时静默跳过（不误报、不阻断主流程）。
    """
    tech_stack = self._recon_brief.get("tech_stack", []) or []
    if not tech_stack:
        return None
    try:
        from vulnclaw.core.data.cve_index_builder import CVEIndex, build_index
        idx = CVEIndex()
        if not idx.load():
            # A8：索引缺失（全新克隆 / 未构建 / 被 .gitignore 忽略未入库）→ 离线从内置
            # cves.json 构建一次，闭合「指纹→CVE→nuclei -id」链路，避免静默跳过导致
            # CVE 专项精扫对所有人永久失效。
            logger.info("[CVE任务] CVE 索引未构建，尝试离线构建（内置 cves.json）")
            try:
                n = build_index()
                if not n or n <= 0:
                    logger.debug("[CVE任务] CVE 索引离线构建无数据，跳过")
                    return None
                idx = CVEIndex()
                if not idx.load():
                    logger.debug("[CVE任务] CVE 索引构建后仍无法加载，跳过")
                    return None
                logger.info(f"[CVE任务] CVE 索引离线构建成功（{n} 条）")
            except Exception as be:  # noqa: BLE001
                logger.debug(f"[CVE任务] CVE 索引离线构建失败，跳过: {be}")
                return None
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[CVE任务] CVE 索引加载失败，跳过: {exc}")
        return None

    # A8.4：情报源增量更新（NVD/ExploitDB/GitHub），仅当配置了相应环境变量才联网。
    try:
        import os as _os
        if (_os.environ.get("NVD_API_KEY") or _os.environ.get("EXPLOITDB_PATH")
                or _os.environ.get("GITHUB_TOKEN")):
            from vulnclaw.core.data.cve_index_builder import sync_intel_sources
            added = await sync_intel_sources()
            if added:
                logger.info(f"[CVE任务] 情报源增量更新索引 +{added} 条")
                idx = CVEIndex()
                idx.load()
    except Exception as ie:  # noqa: BLE001
        logger.debug(f"[CVE任务] 情报源同步失败（忽略）: {ie}")

    seen_ids: set = set()
    hits: list = []
    for comp in tech_stack[:8]:
        if not comp or not str(comp).strip():
            continue
        for candidate in (str(comp).strip(),):
            for rec in idx.search(candidate, min_severity="high", limit=8):
                if rec.cve_id in seen_ids:
                    continue
                seen_ids.add(rec.cve_id)
                hits.append(rec)
                if len(hits) >= 12:
                    break
            if len(hits) >= 12:
                break
        # 复合指纹（如 "Apache/2.4.41 (Ubuntu)"）再按 token 放宽匹配
        for tok in re.split(r"[^a-zA-Z0-9.\-]+", str(comp)):
            tok = tok.strip().lower()
            if len(tok) < 3 or tok in ("http", "https", "version", "server"):
                continue
            for rec in idx.search(tok, min_severity="high", limit=5):
                if rec.cve_id in seen_ids:
                    continue
                seen_ids.add(rec.cve_id)
                hits.append(rec)
                if len(hits) >= 12:
                    break
            if len(hits) >= 12:
                break
        if len(hits) >= 12:
            break

    if not hits:
        return None
    cve_ids = [r.cve_id for r in hits]
    meta = [
        {"cve_id": r.cve_id, "severity": r.severity, "template": r.file_path}
        for r in hits
    ]
    logger.info(
        f"🎯 [CVE任务] 指纹→CVE 命中 {len(cve_ids)} 个高危 CVE（{', '.join(cve_ids[:6])}...），生成 nuclei 专项任务"
    )
    return {
        "type": "cve_scan",
        "target": self.target,
        "cve_ids": cve_ids,
        "cve_meta": meta,
        "priority": 10,
        "created_at": time.time(),
    }
# ==================================================================
# S3.1c: 记忆读取注入——召回 VectorMemory 相似历史经验，命中高价值组合
# （引擎 / URL 模式 / 参数）时给队列内任务追加 memory_hint / memory_boost。
# 仅在既有任务结构上追加字段，不改任何已有键；任何失败都静默跳过。
# ==================================================================
_MEMORY_ENGINE_KEYWORDS = {
    "sqli": ("sqli", "sql", "注入", "inject", "database"),
    "xss": ("xss", "跨站", "script", "reflect"),
    "lfi": ("lfi", "文件包含", "path traversal", "路径遍历"),
    "rfi": ("rfi", "远程包含", "remote include"),
    "cmdi": ("cmdi", "命令注入", "command", "rce"),
    "ssti": ("ssti", "模板注入", "template"),
    "ssrf": ("ssrf", "服务端请求伪造", "server-side"),
    "xxe": ("xxe", "xml external", "xml 外部实体"),
    "idor": ("idor", "越权", "authorization bypass", "权限绕过"),
    "jwt": ("jwt", "json web token"),
    "oauth": ("oauth",),
    "graphql": ("graphql",),
    "file_upload": ("file_upload", "upload", "上传"),
    "el_injection": ("el_injection", "ognl", "spel"),
    "nosql": ("nosql", "mongodb", "mongo"),
    "csrf": ("csrf",),
    "open_redirect": ("open_redirect", "redirect", "重定向"),
    "info_leak": ("info_leak", "信息泄露", "sourcemap", "源码泄露"),
    "nuclei": ("nuclei",),
}


# ---- 先验校准（数据飞轮接线，2026-09-14）----
_LEDGER_BOOSTED_CACHE: Optional[set] = None


def _coverage_fallback_pool(engine_priority, registry) -> set:
    """算出「覆盖率兜底」这一轮要补跑的引擎名集合。

    池 = `engine_priority`（参数级调度池）∪ 全量已注册引擎。
    后者是关键：idor_dual_session / metamorphic / sequence_chain / exposure_fingerprint
    等引擎不进参数级轮换，却照样被 coverage 计进 never_ran（实测 8090 目标 66 个
    never_ran 主要来自这批池外引擎），只补 engine_priority 压根降不下来。

    2026-10-09：**排除 `requires_artifact` 引擎**。兜底任务拿扫描 target（一个 URL）
    当参数喂给引擎；样本型引擎（re_static：吃本地 PE/ELF/APK/DEX 路径）对 URL 只会
    逐条告警 + 零产出，既污染日志，又会在覆盖率统计里**伪装成"该能力已覆盖"**
    ——即本项目反复出现的「注册 ≠ 接线」。样本型引擎的调用只能由**显式生产者**入队。

    提成独立函数是为了**可被行为测试直接调用**（此前是内联推导式，
    只能靠文本匹配断言，那是本项目明令禁止的守卫姿势）。
    """
    pool = set(engine_priority)
    try:
        reg = registry or {}
        if isinstance(reg, dict):
            items = list(reg.items())
        else:
            items = [(str(getattr(e, "name", "") or ""), e) for e in reg]
        pool |= {
            str(getattr(e, "name", "") or k)
            for k, e in items
            if not getattr(e, "requires_artifact", False)
        }
    except Exception:  # noqa: BLE001
        # 兜底不可用 ⇒ 退化为"只跑参数级池"，与改动前同语义（绝不因新机制而少跑核心引擎）
        return set(engine_priority)
    pool.discard("")
    return pool


def _artifact_engines_from_registry(registry) -> list:
    """注册表里所有 `requires_artifact=True` 的引擎名（去重 + 排序）。

    与 `_coverage_fallback_pool` 同口径：`registry` 既可能是 dict
    （`ENGINE_REGISTRY` / `scanner._ENGINE_MAP`），也可能是引擎实例的可迭代集合。
    取不到（属性访问抛异常 / 注册表为 None）就返回 `[]`，**绝不抛**——调用方据此
    打可见告警。`registry=None` 由调用方用于表达"引擎集不可用"。

    为什么按注册表筛而不是硬编码引擎名：本仓库的头号缺陷族就是"注册 ≠ 接线"
    ——硬编码会让"新增样本型引擎"必须改两处（引擎文件 + 这里），必然漏一处，
    而漏的那处表现为**静默不调度**。
    """
    try:
        reg = registry or {}
        if isinstance(reg, dict):
            items = list(reg.items())
        else:
            items = [(str(getattr(e, "name", "") or ""), e) for e in reg]
        names = {
            str(getattr(e, "name", "") or k)
            for k, e in items
            if getattr(e, "requires_artifact", False)
        }
    except Exception:  # noqa: BLE001 - 注册表形态异常 ⇒ 当作"没有样本型引擎"
        return []
    names.discard("")
    return sorted(names)


def _artifact_scan_tasks(artifact_paths, engines) -> list:
    """算出这一轮要发的**样本任务**列表（纯函数：无 I/O、无 settings 依赖）。

    `artifact_paths` × `engines` 的笛卡尔积，每项一个 `artifact_scan` 任务。
    空路径 / 空引擎集 ⇒ `[]`，都是**正常**结果（调用方负责在"给了路径却没有引擎"
    时打可见告警）。

    2026-10-09：拆成独立纯函数是刻意的——理由与 `_coverage_fallback_pool` 完全一样：
    内联在任务生成器里就只能靠文本匹配断言，而那是本项目明令禁止的守卫姿势。
    现在 `tests/test_re_static_guard.py` 可以直接**行为驱动**这个函数。

    ⚠️ `target` 与 `artifact` 同值（不是笔误）：执行器侧 `_execute_artifact_scan`
    还会再硬保证一次。原因见那里的 docstring —— `_execute_global_scan` 取的是
    `task.get("target", self.target)`，一旦 target 缺失就会**回落到扫描 URL**，
    等于拿离线静态引擎去解析一个 URL。
    """
    tasks: list = []
    for raw in artifact_paths or []:
        art = str(raw or "").strip()
        if not art:
            continue
        for eng in engines or []:
            eng_name = str(eng or "").strip()
            if not eng_name:
                continue
            tasks.append({
                "type": "artifact_scan",
                "engine": eng_name,
                "artifact": art,
                "target": art,
                "priority": 6,
            })
    return tasks


async def _emit_artifact_tasks(self) -> int:
    """把 `--artifact` 给出的本地样本路径入队给样本型引擎，返回新增任务数。

    2026-10-09：拆成独立函数（而不是继续内联在 `_generate_tasks` 里）的理由是
    **可被行为驱动**——`_generate_tasks` 是个近千行的巨型方法，内联在里面的代码
    只能靠 AST/文本断言，而那是本项目明令禁止的守卫姿势。这与
    `_coverage_fallback_pool` 的拆分理由同源（该函数 docstring 有同样的说明）。

    ⚠️ 签名首参是 `self`，但**刻意不进 `__all__`、刻意被裸调**
    （`_generate_tasks` 里写的是 `await _emit_artifact_tasks(self)`，不是
    `await self._emit_artifact_tasks()`）：
      · `phases/__init__.py::bind_phase_methods` 只绑定 `__all__` 里的名字，
        漏登记就是 `AttributeError`，被 `_generate_tasks` 的外层 except 吞掉
        ⇒ **整个任务生成静默失败**（本仓库"注册 ≠ 接线"缺陷族在 `__all__` 上的形态）；
      · `tests/` 里有 4 个文件用 `_FakeSelf` 桩**直接**驱动 `_generate_tasks`，
        桩上没有这个方法 ⇒ 走绑定就 `AttributeError`。而这些桩的存在本身就是
        `test_core_imports.py` 记录的事故：「5 个测试文件都给 `_FakeSelf` 写了同名桩
        ⇒ 桩永远命中，真实绑定缺失被完全遮蔽」。
      · 同类可裸调的模块级函数在本文件已有先例：`_coverage_fallback_pool`、
        `_ledger_boosted_engines` 都是裸调。
      裸调同时消掉上面两条风险，且对真实 orchestrator 与任何桩的行为完全一致。

    返回 0 的三种情形都是**正常**的（默认行为完全不变，零回归面）：
      ① `settings.artifact_paths` 为空（没写 `--artifact`）；
      ② 引擎集不可用（打可见 warning，不抛）；
      ③ 注册表里没有 `requires_artifact=True` 的引擎（打可见 warning）。
    """
    # ⚠️ 刻意**不用** `getattr(settings, "artifact_paths", ...)` 兜底：该字段已在
    # config/settings.py 显式声明（`Annotated[List[str], NoDecode]`，alias=ARTIFACT_PATHS），
    # 走显式属性才能让"字段被误删/改名"当场炸出来。getattr 兜底正好会把这个真实缺陷
    # 变成"用户配了 ARTIFACT_PATHS 却静默无效"——tests/test_core_imports.py 里的
    # TestNoNewGetattrSettingsFallback 就在钉这条（第一版写成 getattr，当场被它拦下）。
    art_paths = [str(p).strip() for p in (settings.artifact_paths or []) if str(p or "").strip()]
    if not art_paths:
        return 0
    try:
        from vulnclaw.core.scanner import get_all_engines
        registry = get_all_engines()
    except Exception as exc:  # noqa: BLE001 - 引擎集不可用时不发任务，但要可见
        registry = None
        logger.warning("[engines] 样本任务生成跳过（引擎集不可用）：%s", exc)
    engines = _artifact_engines_from_registry(registry)
    tasks = _artifact_scan_tasks(art_paths, engines)
    if not tasks:
        # 操作者明确给了 --artifact 却没有任何样本型引擎可用 ⇒ **必须可见**：
        # 否则就是"我明明指定了样本，却什么都没发生"（本项目的静默失败族）。
        logger.warning(
            "   [engines] 已指定 %d 个样本路径，但注册表中没有 requires_artifact=True "
            "的可用引擎 ⇒ 未生成任何样本任务",
            len(art_paths),
        )
        return 0
    for task in tasks:
        await self.task_queue.add_task(task, priority=6)
    logger.info(f"   🧬 样本任务 {len(tasks)} 个: {art_paths} × 样本型引擎 {engines}")
    return len(tasks)


def _ledger_boosted_engines(engines) -> set:
    """账本先验：返回"历史确认经验命中"的引擎集合（进程内缓存，一次只读一次账本）。

    依据：feedback_ledger 中 verdict=confirm 的经验按 vuln_type 聚合——某类型真实
    打中过 → 对应引擎在后续任务生成时优先级 +1（把"越扫越准"接进调度）。
    账本不可用/为空 → 空集合（零行为回归）。
    """
    global _LEDGER_BOOSTED_CACHE
    try:
        if _LEDGER_BOOSTED_CACHE is None:
            from vulnclaw.growth.feedback_ledger import get_feedback_ledger
            types_hit: set = set()
            for r in get_feedback_ledger().rows():
                if str(r.get("verdict") or "").lower() in (
                        "confirm", "confirmed", "fixed", "reconfirmed"):
                    t = str(r.get("vuln_type") or "").lower()
                    if t:
                        types_hit.add(t)
            boosted: set = set()
            for eng in (engines or []):
                el = str(eng).lower()
                if any(t in el or el in t for t in types_hit):
                    boosted.add(eng)
            _LEDGER_BOOSTED_CACHE = boosted
        return _LEDGER_BOOSTED_CACHE
    except Exception:  # noqa: BLE001 - 飞轮是增强项，绝不影响任务生成
        return _LEDGER_BOOSTED_CACHE or set()


def _normalize_engine_name(vuln_type: str) -> str:
    """把历史经验的 vuln_type（可能是中文/别名）归一化为引擎名，未命中返回空串。"""
    v = str(vuln_type or "").lower()
    for engine, keywords in _MEMORY_ENGINE_KEYWORDS.items():
        if any(k in v for k in keywords):
            return engine
    return ""


def _extract_url_patterns(text: str) -> list[str]:
    """从 payload/evidence 中提取 URL 路径模式（如 /admin），去重限长。"""
    out = []
    for m in re.findall(r'(/[a-zA-Z0-9_][a-zA-Z0-9_\-./]{2,})', str(text or "")):
        p = m.rstrip('/')
        if p and len(p) >= 3 and p not in out:
            out.append(p)
    return out[:8]


def _extract_param_name(payload: str, evidence: str) -> str:
    """从 payload/evidence 中提取参数名（query 形如 ?id= 或 param=xxx）。"""
    text = f"{payload or ''!s} {evidence or ''!s}"
    m = re.search(r'[?&]([a-zA-Z_][a-zA-Z0-9_]{1,32})=', text)
    if m:
        return m.group(1)
    m = re.search(r'\b(?:param|parameter)s?\s*[=:]\s*([a-zA-Z_][a-zA-Z0-9_]{1,32})', text, re.IGNORECASE)
    if m:
        return m.group(1)
    return ""


def _match_task_memory(task_data: dict, engine_hits: dict, url_hits: dict, param_hits: dict):
    """命中判定：返回 (boost, hint_text, hint_confidence)，boost<=0 表示未命中。

    优先级：URL 模式（最具体，且模式关联引擎在任务引擎池内）> 引擎 > 参数。
    """
    boost = 0.0
    hint_conf = 0.0
    hint_text = ""
    td_type = str(task_data.get("type", "") or "")
    engines: list[str] = []
    if td_type == "engine_bundle":
        engines = [str(e) for e in (task_data.get("engines") or [])]
    elif td_type in ("engine_check", "api_check", "global_scan") and task_data.get("engine"):
        engines = [str(task_data["engine"])]
    target_url = str(task_data.get("target", "") or "")
    param = str(task_data.get("param", "") or "")
    for pattern, (conf, pattern_engine) in url_hits.items():
        if pattern not in target_url:
            continue
        if pattern_engine and engines and pattern_engine not in engines:
            continue
        if conf > boost:
            boost = conf
            hint_conf = conf
            hint_text = f"历史对 {pattern} 的 {pattern_engine or '漏洞'} 命中率高"
    if boost <= 0:
        for engine in engines:
            conf = engine_hits.get(engine, 0.0)
            if conf > boost:
                boost = conf
                hint_conf = conf
                hint_text = f"历史对 {engine} 引擎命中率高"
    if boost <= 0 and param and param in param_hits:
        boost = param_hits[param]
        hint_conf = param_hits[param]
        hint_text = f"历史对参数 {param} 命中率高"
    return boost, hint_text, hint_conf


async def _inject_task_memory_hints(self):
    """S3.1c: taskgen 收尾——召回 VectorMemory 相似历史经验并注入任务字段。

    命中高价值组合（引擎/URL 模式/参数）时给队列内任务追加 memory_hint
    （如 {"hint": "历史对 /admin 的 sqli 命中率高", "confidence": 0.8}）与
    memory_boost（0-1）。查询失败 / 空库 / 开关关闭一律静默跳过，绝不抛错、
    绝不改变既有任务结构。
    """
    if not settings.scan_memory_enabled:
        return
    try:
        memory = getattr(self, "memory", None)
        if memory is None:
            return
        target = str(getattr(self, "target", "") or "")
        if not target:
            return
        brief = getattr(self, "_recon_brief", None)
        tech_stack = brief.get("tech_stack", []) if isinstance(brief, dict) else []
        query = f"{target} {' '.join(str(t) for t in tech_stack[:5])}".strip()
        topk = int(settings.memory_recall_topk)
        recalled = await memory.recall(query, n_results=topk)
        if not recalled:
            return
        import json as _json

        engine_hits: dict = {}
        url_hits: dict = {}
        param_hits: dict = {}
        for rank, raw in enumerate(recalled):
            try:
                entry = _json.loads(raw) if isinstance(raw, str) else (raw or {})
            except Exception:  # noqa: BLE001,S112
                continue
            if not isinstance(entry, dict):
                continue
            conf = max(0.5, round(1.0 - 0.1 * rank, 2))
            vt = str(entry.get("vuln_type", "") or "")
            engine = _normalize_engine_name(vt)
            if engine:
                engine_hits[engine] = max(engine_hits.get(engine, 0.0), conf)
            payload = str(entry.get("payload", "") or "")
            evidence = str(entry.get("evidence", "") or "")
            for pattern in _extract_url_patterns(payload + " " + evidence):
                if pattern not in url_hits or conf > url_hits[pattern][0]:
                    url_hits[pattern] = (conf, engine)
            pname = _extract_param_name(payload, evidence)
            if pname:
                param_hits[pname] = max(param_hits.get(pname, 0.0), conf)
        if not (engine_hits or url_hits or param_hits):
            return
        queue = getattr(self, "task_queue", None)
        if queue is None:
            return
        pending = getattr(queue, "_pending_tasks", None) or {}
        injected = 0
        for task in pending.values():
            td = getattr(task, "task_data", None)
            if not isinstance(td, dict):
                continue
            boost, hint_text, hint_conf = _match_task_memory(td, engine_hits, url_hits, param_hits)
            if boost <= 0:
                continue
            td["memory_hint"] = {"hint": hint_text, "confidence": round(hint_conf, 2)}
            td["memory_boost"] = round(min(1.0, max(0.0, boost)), 2)
            # P2-④：历史有效 payload 直接喂给任务（feedback_ledger 按确认次数
            # 排序、fp 污染剔除；与 memory_hint 同源同开关，失败静默）。
            _vt = str(td.get("engine") or td.get("vuln_type") or "")
            if _vt:
                try:
                    from vulnclaw.growth.bridges import adaptive_payloads
                    _rec = adaptive_payloads(_vt, tech_stack=tech_stack, k=3)
                    if _rec:
                        td["suggested_payloads"] = _rec
                except Exception:  # noqa: BLE001,S110
                    pass
            injected += 1
        if injected:
            logger.info(f"   [TaskMem] 历史经验注入 {injected} 个任务（memory_hint/memory_boost）")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[TaskMem] 记忆召回/注入失败（不影响任务生成）: {exc}")


async def _inject_three_layer_plan(self):
    """P3-8：三层决策——战略层规划注入（默认关；开关 settings.ai_three_layer）。

    战略层（LLM 可用时增强 / 否则确定性启发式）产出高价值路径 Top-N →
    以 `strategic_priority` 字段注入队列内任务（与 memory_boost 同构，
    消费端可渐进接入）。失败一路静默，绝不影响任务生成。
    """
    try:
        from vulnclaw.ai.v100.decision_layers import (
            inject_strategic_fields,
            strategic_plan_llm,
            three_layer_enabled,
        )
        if not three_layer_enabled():
            return
        brief = getattr(self, "_recon_brief", None) or {}
        findings = getattr(self, "findings", None) or []
        plan = await strategic_plan_llm(brief, findings if isinstance(findings, list) else [])
        queue = getattr(self, "task_queue", None)
        pending = getattr(queue, "_pending_tasks", None) or {}
        n = inject_strategic_fields(list(pending.values()), plan)
        if n:
            logger.info(f"   [ThreeLayer] 战略层注入 {n} 个任务（source={plan.get('source')}）")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[ThreeLayer] 战略层注入失败（不影响任务生成）: {exc}")


__all__ = ['_check_default_creds', '_ai_tactical_assessment', '_gen_cve_task', '_generate_tasks', '_enqueue_subdomain_tasks', '_collect_idor_candidates', '_inject_task_memory_hints', '_run_idor_dual_session_line', '_run_invariant_diff_line', '_run_nuclei_community_line', '_run_sequence_chain_line', '_run_veteran_digest_line', '_collect_write_candidates',
                 '_run_vulnspec_line', '_run_metamorphic_line', '_collect_probe_endpoints',
                 '_run_playbook_line', '_run_symbolic_line', '_run_chain_planner_line', '_scan_idor']

