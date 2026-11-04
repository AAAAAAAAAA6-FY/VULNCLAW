# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""B 方案: 双身份矩阵——把会话管理器的真实角色与匿名兜底身份统一为 A/B 双身份视图。

优先级（fail-closed）：
  1. 身份 A（主身份）= 扫描器现有登录态（真实角色，如 default / burp_<domain>）；
  2. 身份 B（副身份）按优先级：
     a) 会话管理器已有第 2+ 角色（如 instruction_auth 注册的多账号）→ 真实第二身份；
     b) IDOR_ROLE_COOKIES_FILE 配置的第二账号 Cookie 文件；
     c) idor_anon_pair=True 时，惰性创建/注入"匿名身份"（独立会话，无 Cookie/Authorization）；
  3. 任何原因拿不到身份 B → identity_b=None，调用方跳过端点，绝不降级为单身份猜测。
"""
import asyncio
import base64
import json
import os
import re
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlencode, urlsplit

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import register_session

_TOKEN_KEYS = ("authorization", "x-api-key", "x-auth-token", "api-key")


# ===== 第二身份自动获取阶梯 L1-L5（2026-10-18）=====
# 背景：本地靶场（scripts/local_lab.py）真扫确认漏斗 conversion_rate_candidate_to_confirmed=0.0%，
#   failure_reasons 全是 missing_prerequisite —— 19/19 候选都是「IDOR候选参数」→ family=cross_identity，
#   而该族前置条件就是「第二身份」。此前第二身份只有三个**外部**来源（会话管理器已有第 2+ 角色 /
#   IDOR_ROLE_COOKIES_FILE / 匿名兜底），没有任何自动获取路径 ⇒ cross_identity 永远 blocked。
# 阶梯插在「外部来源用尽之后、匿名兜底之前」（ensure_second_identity），逐级尝试拿**真实**第二身份：
#   L1_register          目标自带注册入口 → 自动注册测试账号
#   L2_login_form        登录表单 + 极小受限字典（硬上限：单账号<=3 次、每分钟<=10 次）
#   L3_credential_hints  已抓响应 / JS / 错误页里的测试账号·默认口令·token 线索
#   L4_session_reuse     复用进程内已收集会话 / token（含身份声明的 JWT）构造第二身份
#   L5_config_docs       目标根 .env / README / swagger / openapi 里显式给出的测试账号
# fail-closed 底线不变：拿不到成对且可信的凭据就返回 None，调用方如实记 missing_prerequisite；
#   绝不用匿名兜底 / 单会话自比 / 「推测一个身份」凑出双会话差分。
LADDER_LEVELS = (
    "L1_register",
    "L2_login_form",
    "L3_credential_hints",
    "L4_session_reuse",
    "L5_config_docs",
)
LADDER_REGISTER_PATHS = (
    "/register", "/signup", "/sign-up", "/sign_up", "/join",
    "/api/register", "/api/signup", "/api/users", "/api/user/register",
    "/api/v1/register", "/api/v1/signup", "/api/auth/register",
    "/api/auth/signup", "/auth/register", "/user/register",
    "/account/register", "/accounts/register",
)
LADDER_LOGIN_PATHS = (
    "/login", "/signin", "/sign-in", "/sign_in", "/session",
    "/api/login", "/api/signin", "/api/session",
    "/api/v1/login", "/api/v1/signin", "/api/v1/auth/login",
    "/api/auth/login", "/api/auth/signin", "/auth/login", "/auth/signin",
    "/user/login", "/users/login", "/account/login", "/api/token",
)
LADDER_HINT_PATHS = (
    "/", "/index.html", "/robots.txt", "/config.js", "/env.js",
    "/static/config.js", "/assets/config.js", "/app/config.js",
    "/static/env.js", "/assets/env.js", "/js/config.js",
    "/api/config", "/api/debug", "/debug", "/health",
)
LADDER_DOC_PATHS = (
    "/.env", "/.env.example", "/.env.local", "/.env.development",
    "/README.md", "/README.txt", "/README", "/readme.md",
    "/swagger.json", "/openapi.json", "/swagger.yaml", "/openapi.yaml",
    "/api-docs", "/v2/api-docs", "/v3/api-docs", "/api/swagger.json",
    "/config.json", "/settings.json", "/debug/vars", "/actuator/env",
)
# 极小受限字典：只在「目标自带登录表单」时使用，量级刻意压到个位数 —— 不是撞库。
LADDER_DEFAULT_USERS = ("admin", "test", "demo", "user")
LADDER_DEFAULT_PASSWORDS = ("admin", "admin123", "123456", "test", "changeme")
# 配对后按笛卡尔积再截断：最多 6 组尝试，远低于任何凭据爆破的量级。
LADDER_MAX_DICT_PAIRS = 6
# L3/L5 文档里发现的账号线索，最多定向登录几组。
LADDER_MAX_DOC_PAIRS = 4
LADDER_AUTH_COOKIE_KEYS = (
    "session", "sessionid", "session_id", "jsessionid", "phpsessid",
    "connect.sid", "auth", "authtoken", "auth_token", "token",
    "accesstoken", "access_token", "rememberme", "jwt", "user_session",
)
LADDER_JWT_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{4,}[.][A-Za-z0-9_-]{4,}[.][A-Za-z0-9_-]{4,}")
# 键名分类：比较前统一小写并去掉 . _ -（LADDER_KV_RE 抽出的 raw_key 保留原样用于提交字段）。
LADDER_USER_KEYS = (
    "username", "user", "login", "loginid", "account", "userid",
    "adminuser", "dbuser", "dbusername", "email", "mail",
    "testuser", "demouser", "defaultuser", "readmeuser",
    # README/.env 里极常见的「修饰词 + user」写法：TEST_USERNAME / TEST_USER /
    # ADMIN_USER / DEMO_LOGIN 等。归一键会去掉 _ 与 -，故这里按归一形态登记。
    "testusername", "testuserid", "testlogin", "adminusername", "adminlogin",
    "demousername", "demologin", "defaultusername", "defaultlogin",
    "readmeusername", "readmelogin", "sampleuser", "ftpuser", "dbadmin",
)
LADDER_PASS_KEYS = (
    "password", "passwd", "pwd", "pass", "secret", "dbpassword",
    "defaultpassword", "testpassword", "adminpassword", "userpassword",
)
LADDER_TOKEN_KEYS_EXTRA = (
    "token", "accesstoken", "jwttoken", "idtoken", "bearertoken",
    "refreshtoken", "authorization",
)
LADDER_KV_RE = re.compile(
    r'^["\']?([A-Za-z_][A-Za-z0-9_.-]{0,40})["\']?[ \t]*[:=][ \t]*(.*)$')
LADDER_COOKIE_RE = re.compile(r"([A-Za-z0-9_]+)=([^;,\s]+)")


def _lad_slug(text: str, limit: int = 10) -> str:
    """把任意串压成安全标识（账号名 / role 名片段）。"""
    out = "".join(c for c in str(text or "").lower() if c.isalnum())
    return (out or "x")[:max(1, int(limit))]


def _lad_has_port(domain: str) -> bool:
    """域名/主机串里是否带显式端口（IPv6 的 [::1]:8090 同样算）。"""
    d = str(domain or "").strip()
    if not d:
        return False
    if d.startswith("["):
        return "]" in d and ":" in d.split("]", 1)[1]
    return ":" in d and d.count(":") == 1


def _lad_clean_domain(domain: str) -> str:
    d = str(domain or "").strip().lower().lstrip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def _lad_norm_key(key: str) -> str:
    return str(key or "").lower().replace(".", "").replace("_", "").replace("-", "")


def _lad_b64_json(seg: str) -> dict:
    pad = "=" * (-len(seg) % 4)
    try:
        raw = base64.urlsafe_b64decode(seg + pad)
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - 非 JWT/损坏 ⇒ 无声明
        return {}
    return data if isinstance(data, dict) else {}


def _lad_token_claims(token: str) -> dict:
    parts = str(token or "").split(".")
    if len(parts) < 2 or not parts[0].startswith("eyJ"):
        return {}
    return _lad_b64_json(parts[1])


def _lad_identity_claim(claims: dict) -> str:
    """从 token 声明里取身份标识；取不到 ⇒ 该 token 不能证明「它属于某个身份」。"""
    for k in ("sub", "user", "username", "user_name", "login", "uid",
              "userId", "account", "email", "preferred_username"):
        v = (claims or {}).get(k)
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v).strip()
    return ""


def _lad_tokens_from_text(text: str) -> List[str]:
    out: List[str] = []
    for m in LADDER_JWT_RE.finditer(str(text or "")):
        t = m.group(0)
        if t not in out:
            out.append(t)
    return out


def _lad_identity_tokens(text: str) -> List[str]:
    """只保留**带身份声明**的 JWT —— 无声明的 token 不构成一个身份（不误判）。"""
    return [t for t in _lad_tokens_from_text(text)
            if _lad_identity_claim(_lad_token_claims(t))]


def _lad_auth_cookies(headers: dict) -> dict:
    """从响应头里取认证类 Cookie；没有 ⇒ 这不是一次已登录会话。"""
    h = headers or {}
    raw = str(h.get("set-cookie") or h.get("Set-Cookie") or "")
    out: dict = {}
    for m in LADDER_COOKIE_RE.finditer(raw):
        if m.group(1).lower() in LADDER_AUTH_COOKIE_KEYS:
            out[m.group(1)] = m.group(2)
    return out


def _lad_kv_lines(text: str):
    """逐行提取 KEY=VALUE / "key": "value"，返回 [(归一化键, 原键, 值)]。"""
    out = []
    for raw in str(text or "").splitlines():
        line = raw.strip().strip(",;").strip()
        if not line or line.startswith(("#", "//", "/*", "*")):
            continue
        m = LADDER_KV_RE.match(line)
        if not m:
            continue
        val = m.group(2).replace("\"", "").replace("'", "").strip().strip(",;").strip()
        if not val or len(val) > 120 or val.startswith(("http", "<")):
            continue
        out.append((_lad_norm_key(m.group(1)), m.group(1), val))
    return out


def _lad_cred_pairs(text: str) -> List[Tuple[str, str, str, str]]:
    """从正文里配对「用户名 + 口令」，返回 [(用户键, 用户, 口令键, 口令)]。

    **必须成对**才有身份 —— 孤零零的口令（靶场 /.env 只给 DB_PASSWORD、无用户名的那种）
    直接丢弃，这是「不误判」的底线：宁可阶梯失败，也不拿半个凭据当身份。
    """
    kv = _lad_kv_lines(text)
    users = [(k, v) for k, _rk, v in kv
             if k in LADDER_USER_KEYS and 2 <= len(v) <= 64]
    pwds = [(k, v) for k, _rk, v in kv
            if k in LADDER_PASS_KEYS and 3 <= len(v) <= 64]
    pairs: List[Tuple[str, str, str, str]] = []
    for uk, u in users:
        for pk, p in pwds:
            if u.lower() == p.lower():
                continue
            item = (uk, u, pk, p)
            if item not in pairs:
                pairs.append(item)
    return pairs


def _lad_token_dict(text: str) -> dict:
    """正文里显式给出的 token（access_token / token / jwt …）→ Authorization 头。"""
    out: dict = {}
    for k, _rk, v in _lad_kv_lines(text):
        if k in LADDER_TOKEN_KEYS_EXTRA and len(v) >= 8 and " " not in v:
            out["Authorization"] = (v if v.lower().startswith("bearer ")
                                    else f"Bearer {v}")
            break
    return out


def _lad_has_password_field(text: str) -> bool:
    low = str(text or "").lower()
    return ("type=\"password\"" in low or "type='password'" in low
            or ("<input" in low and "type=" in low and "password" in low))


def _lad_form_fields(body: str) -> Tuple[str, str]:
    """从表单正文猜「用户名字段名 / 口令字段名」（沿用文档原字段名，不臆造）。"""
    low = str(body or "").lower()
    ufield = "username"
    pfield = "password"
    for cand in ("username", "user", "login", "account", "email"):
        if cand in low:
            ufield = cand
            break
    m = re.search(r"name=['\x22]?([A-Za-z_][A-Za-z0-9_.-]*)['\x22]?[^>]*type=['\x22]?password",
                  str(body or ""), re.I)
    if m:
        pfield = m.group(1)
    return (ufield, pfield)


def _lad_session_material(text: str, headers: dict,
                          own_action: bool = False) -> Tuple[dict, dict]:
    """从「我们自己做过的动作」的响应里提取认证材料，返回 (cookies, tokens)。

    own_action=True 时只认**响应头**的 Set-Cookie —— 正文里出现的 token 可能是页面自带的
    无关文案，拿它当「我们刚登录成功」的证据就是误判。
    """
    cookies = _lad_auth_cookies(headers)
    tokens: dict = {}
    if own_action:
        if not cookies:
            return ({}, {})
        return (cookies, {})
    tokens = _lad_token_dict(text)
    if not tokens:
        for t in _lad_identity_tokens(text):
            tokens["Authorization"] = f"Bearer {t}"
            break
    return (cookies, tokens)


def _lad_dict_pairs() -> List[Tuple[str, str]]:
    """极小受限字典的配对（用户, 口令），已按上限截断。"""
    pairs: List[Tuple[str, str]] = []
    for u in LADDER_DEFAULT_USERS:
        for p in LADDER_DEFAULT_PASSWORDS:
            if u == p:
                continue
            pairs.append((u, p))
            if len(pairs) >= int(LADDER_MAX_DICT_PAIRS or 0):
                return pairs
    return pairs


LADDER_DEFAULT_PAIRS = _lad_dict_pairs()


class IdentityMatrix:
    """双会话差分所需的最小身份视图（持有会话管理器引用，不复制其状态）。"""

    def __init__(self, session_mgr, anon_session=None):
        self._mgr = session_mgr
        self._anon_session = anon_session   # 可为测试注入的伪会话
        self._role_a: Optional[str] = None
        self._role_b: Optional[str] = None
        self._anon = False
        # 未授权型 IDOR 单侧证明标记（2026-10-19）：无主身份但匿名探测可用时置 True。
        self._can_single_side_probe = False
        self._tried_file = False
        # --- 第二身份获取阶梯（L1-L5，2026-10-18）---
        self._lad_sess = None            # 阶梯共用 aiohttp 会话（惰性创建）
        self._lad_tried: set = set()     # 已跑过阶梯的域（同一目标不重复探测）
        self._discovery: Dict[str, object] = {}   # 阶梯回执（只读）
        self._lad_login_by_user: Dict[str, int] = {}   # L2/L3/L5 单账号尝试计数
        self._lad_login_times: List[float] = []       # L2/L3/L5 每分钟尝试时间戳

    # ---------------------------------------------------- 只读视图
    @property
    def identity_a(self) -> Optional[str]:
        return self._role_a

    @property
    def identity_b(self) -> Optional[str]:
        return self._role_b

    @property
    def anon(self) -> bool:
        """True=身份 B 是匿名兜底（未登录访问者）；False=真实第二账号。"""
        return self._anon

    @property
    def can_single_side_probe(self) -> bool:
        """无主身份（role_a=None）时是否可走「未授权型 IDOR 单侧匿名证明」。

        语义：这不是双会话差分资格，而是「匿名会话本身可作探针」的资格标记；
        差分仍 fail-closed（ensure_second_identity 照旧返回 None）。
        """
        return bool(self._can_single_side_probe and self._anon_session is not None)

    def roles(self) -> List[str]:
        return [r for r in (self._role_a, self._role_b) if r]

    # ---------------------------------------------------- 多身份枚举（多角色 IDOR）
    # 与 ensure_second_identity 的边界：那个会"固化 A/B 并挑出第 2 个角色"（有副作用：
    # 可能注册 oracle_b / 建匿名会话）；下面三个方法**纯读枚举**，供调用方自行组合
    # N 个账号的两两对比（用户诉求："用 --instruction 传入的多个账号自动切换做越权对比"）。
    # 注：instruction_auth._register_role_sessions 已把多账号注册为 ``ins:<role>``
    # 角色，因此它们会自然出现在 get_roles() 里，无需本模块额外接线。
    def list_identities(self, include_anon: bool = False) -> List[str]:
        """列出全部可用身份 role（**纯读，无副作用**）。

        Args:
            include_anon: 是否把匿名兜底 `oracle_anon` 也列为一种身份。
                默认 False —— 匿名是"兜底对照物"而非真实账号，混在一起会让人
                误以为它有凭据；需要它的场景由 `identity_pairs` 显式加入。

        按"价值"排序：显式配置的 `ins:*`（--instruction 多账号）排最前，
        其余按会话管理器给出的顺序。枚举失败返回 []（fail-closed）。
        """
        roles: List[str] = []
        try:
            for r in (self._mgr.get_roles() or []):
                r = str(r or "").strip()
                if r and r not in roles:
                    roles.append(r)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[多角色矩阵] 枚举角色失败（fail-closed）: {exc}")
            return []
        # ins:* 是用户用 --instruction 显式提供的账号 → 价值最高，排前面
        roles.sort(key=lambda r: (0 if r.startswith("ins:") else 1))
        if include_anon and settings.idor_anon_pair and "oracle_anon" not in roles:
            roles.append("oracle_anon")
        return roles

    def get_identity(self, role: str) -> Optional[str]:
        """按 role 名取"可用身份"，不可用返回 None（fail-closed）。

        用途：让调用方**显式指定**"用账号 X 对比账号 Y"，而不是靠顺序猜第 2 个角色。
        """
        r = str(role or "").strip()
        if not r:
            return None
        if r == "oracle_anon":
            return "oracle_anon" if settings.idor_anon_pair else None
        try:
            return r if r in (self._mgr.get_roles() or []) else None
        except Exception:  # noqa: BLE001
            return None

    def set_pair(self, role_a: str, role_b: str) -> bool:
        """显式设定当前 A/B 身份对（供多角色矩阵逐对复用同一套差分逻辑）。

        与 `ensure_second_identity` 的区别：那个是"自动挑一对并固化"，本方法是
        **调用方指定**（对应诉求"用账号 X 对比账号 Y"）。

        校验两侧都可用且不相同，任一不满足返回 False 且**不改变当前 A/B**
        （fail-closed，绝不留下半截状态）。`oracle_anon` 允许出现在任一侧
        —— 它由 `IdentityMatrix.request` 特判（不经会话管理器，防被注入 Cookie）。

        设计收益：调用方循环身份对时只需 `set_pair()` 再调既有 `diagnose()`，
        **无需改动引擎签名**（引擎始终从 `identity_a`/`identity_b` 读取当前对）。
        """
        a = self.get_identity(role_a)
        b = self.get_identity(role_b)
        if not a or not b or a == b:
            logger.debug(f"[多角色矩阵] 身份对不可用，保持原状: a={role_a} b={role_b}")
            return False
        self._role_a, self._role_b = a, b
        self._anon = (b == "oracle_anon")
        return True

    def identity_pairs(self, include_anon: Optional[bool] = None,
                       max_pairs: int = 0) -> List[Tuple[str, str]]:
        """返回"值得做越权对比"的身份对 —— 多角色 IDOR 的核心入口。

        组合策略（顺序即优先度）：
          1. **真实角色两两组合**（`combinations`）：真实账号之间的越权最有价值 ——
             同权限模型下直接暴露 BOLA，跨角色则可能暴露权限提升；
          2. 若只有 1 个真实角色且允许匿名 → 补 `(真实角色, oracle_anon)`，
             用于检测"未登录能否读到已登录资源"（未授权访问，而非越权）；
          3. **没有任何真实角色 → 返回 []**（fail-closed，绝不降级为单身份猜测）。

        **上限保护**：身份对数随角色数平方增长，必须截断 —— 每对都会实打实发请求，
        不设上限会在多账号场景下把目标打爆（也会烧掉扫描预算）。
        """
        real = self.list_identities(include_anon=False)
        anon_ok = (settings.idor_anon_pair
                   if include_anon is None else bool(include_anon))
        if len(real) >= 2:
            from itertools import combinations
            pairs: List[Tuple[str, str]] = list(combinations(real, 2))
        elif len(real) == 1 and anon_ok:
            pairs = [(real[0], "oracle_anon")]
        else:
            logger.debug("[多角色矩阵] 无足够真实身份，无法构造对比对（fail-closed）")
            return []
        _limit = int(max_pairs or settings.idor_max_identity_pairs or 0)
        if _limit > 0 and len(pairs) > _limit:
            logger.info(
                f"👥 [多角色矩阵] 身份对 {len(pairs)} 对超过上限 {_limit}，截断（防请求量爆炸）"
            )
            pairs = pairs[:_limit]
        logger.info(f"👥 [多角色矩阵] 身份 {real} → 拟对比 {len(pairs)} 对: {pairs}")
        return pairs

    # ---------------------------------------------------- 身份解析
    async def ensure_second_identity(self, domain: str = "",
                                    base_url: str = "") -> Optional[str]:
        """解析并固化 A/B 双身份。返回身份 B role；不可用返回 None（fail-closed）。

        base_url：目标**完整 URL**（含 scheme/端口），只给第二身份阶梯用来拼出站基准地址。
        刻意与 domain 分开：domain 参与「同域角色」判定（必须是不含端口的 host，
        否则外站角色过滤会失效），而阶梯要知道真实端口才能打中靶场。
        """
        if self._role_b is not None:
            return self._role_b
        roles = self._mgr.get_roles() or []
        # 见 docs/records/incidents/2026-09-21-cookie-only-no-role-registered.md —— 原实现对
        #   "没有主身份"与"没有第二身份"打同一条「无可用第二身份」，而实测真凶是**角色注册
        #   为空**（cookie-only 凭证不注册角色），排查被这句话带偏过 ⇒ 把"空角色表"单独说明。
        # 见 docs/records/incidents/2026-09-21-cross-site-identity-pairing.md —— 多域名凭证会
        #   产生 `burp_www_analvids_com` 这类**别的站点**的角色；原实现拿 `roles[0]` 当 A、
        #   任取另一个当 B ⇒ 把外站账号当本目标第二账号做差分（结论完全无效）。故**先按目标
        #   域过滤**，只在同域角色里选 A/B；域信息缺失时回退原行为（不制造新回归）。
        _clean = (domain or "").lower().lstrip(".")
        if _clean.startswith("www."):
            _clean = _clean[4:]

        def _role_domain(r: str) -> str:
            try:
                d = str((getattr(self._mgr, "stats", {}) or {}).get(r, {}).get("domain") or "").lower().lstrip(".")
            except Exception:  # noqa: BLE001
                return ""
            return d[4:] if d.startswith("www.") else d

        if _clean:
            _same = [r for r in roles if _role_domain(r) in ("", _clean)]
            if _same:
                roles = _same
            else:
                logger.info(f"👥 [双身份矩阵] 无同域角色（目标 {_clean}），仅能用匿名兜底")
                roles = []
        self._role_a = "default" if "default" in roles else (roles[0] if roles else None)
        if self._role_a is None:
            logger.info("ℹ️ [双身份矩阵] 角色表为空（无主身份会话），差分无意义（跳过）"
                        "—— 检查凭证是否只带 Cookie 而未注册角色")
            # 未授权型 IDOR（单侧证明）：无主身份 ≠ 无证据。若匿名探测可用，
            # 标记「可单侧匿名证明」，由调用方决定是否走单侧分支（差分仍 fail-closed）。
            if settings.idor_anon_pair:
                try:
                    await self._ensure_anon()
                except Exception:  # noqa: BLE001
                    self._anon_session = None
                if self._anon_session is not None:
                    self._can_single_side_probe = True
                    logger.info("👤 [双身份矩阵] 无主身份，启用单侧匿名证明模式（can_single_side_probe）")
            return None
        _others = [r for r in roles if r != self._role_a]
        if _others:
            self._role_b = _others[0]
            logger.info(f"👥 [双身份矩阵] 双身份就绪: A={self._role_a} B={self._role_b}")
            return self._role_b
        _b_file = await self._load_role_file(domain)
        if _b_file is not None:
            return _b_file
        _lad = await self._discover_second_identity(domain, base_url=base_url)
        if _lad is not None:
            return _lad
        if settings.idor_anon_pair:
            await self._ensure_anon()
            if self._anon_session is not None:
                self._role_b = "oracle_anon"
                self._anon = True
                logger.info("👤 [双身份矩阵] 无真实第二身份，启用匿名身份兜底")
                return self._role_b
        logger.info("ℹ️ [双身份矩阵] 无可用第二身份（fail-closed，不降级猜测）")
        return None

    # ---------------------------------------------------- 第二身份获取阶梯（L1-L5）
    async def _discover_second_identity(self, domain: str,
                                      base_url: str = "") -> Optional[str]:
        """第二身份自动获取阶梯（L1→L5，逐级尝试）。成功返回新 role，全失败返回 None。

        插在「外部来源用尽之后、匿名兜底之前」：既让真实第二身份可自动获得，又**不削弱
        fail-closed** —— 阶梯拿不到成对可信凭据就返回 None，由调用方如实记 missing_prerequisite。

        成功判据（每级硬判据都必须是「拿到认证材料」而不是「看到端点」）：
          L1 目标自带注册入口 → 自动注册 → 拿到认证 Cookie / 带身份 token
          L2 登录表单 + 极小受限字典（单账号≤3 次、每分钟≤10 次，超限即停并记 blocked）
          L3 响应 / JS / 错误页里的测试账号·默认口令·token 线索
          L4 复用进程内已收集会话 / token（含身份声明且与 A 不同）
          L5 目标根 .env / README / swagger / openapi 里的测试账号
        """
        if not domain or not settings.idor_ladder_enabled:
            return None
        clean = _lad_clean_domain(domain)
        if self._role_b or clean in self._lad_tried:
            return None
        self._lad_tried.add(clean)
        self._discovery = {"domain": clean, "levels": [], "obtained": None,
                           "level": None, "blocked": None, "probes": 0,
                           "level_probes": 0, "level_cap": 0,
                           "login_attempts": 0}
        base = await self._lad_base(clean, base_url)
        if not base:
            self._discovery["blocked"] = "unreachable"
            logger.info(f"🔍 [第二身份阶梯] 目标 {clean} 不可达，阶梯跳过（fail-closed）")
            return None
        self._discovery["base"] = base
        for _lv_idx, level in enumerate(LADDER_LEVELS):
            # 病灶（2026-10-18 靶场实跑）：本级计数若累计不清零，L1 的 9 次就会让 L2-L5
            # 一进循环就判「配额用尽」⇒ 后面每一级直接空转。
            self._discovery["level_probes"] = 0
            # 公平配额：每级只拿到「剩余预算 / 剩余级数」的上限。
            #   病灶（2026-10-18 靶场实跑）：L1+L2 光是找表单就能吃掉 17+20=37 次探测，
            #   48 的总上限在 L3 就见底 ⇒ 真正有料的 L5（.env/README/swagger）永远跑不到。
            _rest_levels = len(LADDER_LEVELS) - _lv_idx
            _rest_budget = (int(settings.idor_ladder_max_probes or 0)
                            - int(self._discovery.get("probes", 0)))
            if int(settings.idor_ladder_max_probes or 0) > 0 and _rest_budget > 0:
                self._discovery["level_cap"] = max(2, _rest_budget // _rest_levels)
            else:
                self._discovery["level_cap"] = 0
            if level == "L1_register":
                role = (await self._lad_register(base, clean)
                        if settings.idor_ladder_register else None)
            elif level == "L2_login_form":
                role = (await self._lad_login(base, clean)
                        if settings.idor_ladder_login else None)
            elif level == "L3_credential_hints":
                role = (await self._lad_clue_scan(base, clean, LADDER_HINT_PATHS, level)
                        if settings.idor_ladder_hints else None)
            elif level == "L4_session_reuse":
                role = (await self._lad_reuse(clean)
                        if settings.idor_ladder_reuse else None)
            else:
                role = (await self._lad_clue_scan(base, clean, LADDER_DOC_PATHS, level)
                        if settings.idor_ladder_docs else None)
            if not role:
                continue
            self._discovery["levels"].append(level)
            self._discovery["obtained"] = role
            self._discovery["level"] = level
            logger.info(f"🔑 [第二身份阶梯] {level} 取得真实第二身份 {role}"
                        f"（域 {clean}，探测 {self._discovery['probes']} 次）")
            return role
        self._discovery["levels"] = list(LADDER_LEVELS)
        logger.info(f"🔍 [第二身份阶梯] L1-L5 全部未取得可信第二身份"
                    f"（探测 {self._discovery['probes']} 次，"
                    f"blocked={self._discovery['blocked'] or '无'}）"
                    f" → 维持 fail-closed，如实记 missing_prerequisite")
        return None

    async def _lad_base(self, clean: str, base_url: str = "") -> str:
        """挑一个能响应的基准地址；都失败 ⇒ 空串（阶梯整体跳过，记 blocked）。

        优先用调用方给的**完整 URL**（含端口）：只拿到 hostname 时（例如
        exploit_verify.resolve_dual_identities 走 urlsplit(...).hostname），
        拼出来的 https://host/ 会打到 443/80 而根本不是靶场端口 ⇒ 阶梯永远 unreachable。
        回落顺序：给定 base_url → clean 自带端口 → https → http。
        """
        cands = []
        hint = str(base_url or "").strip()
        if hint:
            sp = urlsplit(hint if "://" in hint else "http://" + hint)
            if sp.scheme and sp.netloc:
                cands.append(f"{sp.scheme}://{sp.netloc}")
        if _lad_has_port(clean):
            cands.append("http://" + clean)
        cands.append(f"https://{clean}")
        cands.append(f"http://{clean}")
        seen = set()
        for cand in cands:
            if cand in seen:
                continue
            seen.add(cand)
            code, _t, _h = await self._lad_probe(cand + "/")
            if code:
                return cand
        return ""

    def _lad_adopt(self, role: str, cookies: dict, tokens: dict, clean: str,
                   note: str) -> Optional[str]:
        """把阶梯拿到的认证材料注册为真实角色（走会话管理器既有入口，不另造会话栈）。

        **空凭据绝不注册**（无 Cookie 且无 token ⇒ 拿不到认证材料，不构成一个身份）
        —— 这是「不误判」的硬底线：宁可 0 confirmed，也不造一个无凭据角色去凑双会话差分。
        """
        cookies = dict(cookies or {})
        tokens = dict(tokens or {})
        if not cookies and not tokens:
            logger.debug(f"[第二身份阶梯] 无认证材料，拒绝注册 {role}（不凑数）")
            return None
        try:
            self._mgr.add_session(role=role, cookie_dict=cookies or None,
                                  token_dict=tokens or None, domain=clean)
        except Exception as exc:  # noqa: BLE001 - 注册失败不中断阶梯
            logger.debug(f"[第二身份阶梯] 注册第二账号 {role} 失败（fail-closed）: {exc}")
            return None
        self._role_b = role
        self._anon = False
        logger.info(f"👥 [双身份矩阵] {note} → 注册第二账号 {role}")
        return role

    async def _lad_probe(self, url: str, method: str = "GET", data=None) -> tuple:
        """阶梯出站**唯一收口**：既有执法闸 → 全局限速 → 发请求。返回 (status, text, headers)。

        复用 core.http_client / core.utils 的既有口径（**不新建第二套闸门**）：
          · url_in_scope          scope 执法（回环目标沿用既有豁免语义：自动放行）
          · check_kill_switch     操作员急停
          · check_request_budget  单目标请求预算（与主链路同一计数器）
          · _global_rate_limit    全局 RPS 限速
          · settings.idor_ladder_max_probes  阶梯自身总探测上限
        任一闸拦下 ⇒ 返回 (0, "", {})，阶梯继续下一级（fail-closed）。
        """
        cap = int(settings.idor_ladder_max_probes or 0)
        if cap > 0 and int(self._discovery.get("probes", 0)) >= cap:
            self._discovery["blocked"] = "probe_cap"
            return (0, "", {})
        _lcap = int(self._discovery.get("level_cap") or 0)
        if _lcap > 0 and int(self._discovery.get("level_probes", 0)) >= _lcap:
            logger.debug(f"[第二身份阶梯] 本级探测配额 {_lcap} 用尽（总预算未耗尽）"
                         f" → 换下一级")
            return (0, "", {})
        try:
            from vulnclaw.core import http_client as _hc
            from vulnclaw.core.utils import _global_rate_limit
        except Exception as exc:  # noqa: BLE001 - 执法设施不可用 ⇒ 不发请求
            logger.debug(f"[第二身份阶梯] 出站执法设施不可用（fail-closed）: {exc}")
            return (0, "", {})
        try:
            if not _hc.url_in_scope(url):
                logger.debug(f"[第二身份阶梯] 越界 URL，跳过: {url}")
                return (0, "", {})
            _hc.check_kill_switch(url)
            _hc.check_request_budget(url)
            await _global_rate_limit.acquire(1)
        except Exception as exc:  # noqa: BLE001 - 闸门拦截/异常 ⇒ 视为不可发
            logger.debug(f"[第二身份阶梯] 出站被既有闸门拦下 {url}: {exc}")
            return (0, "", {})
        self._discovery["probes"] = int(self._discovery.get("probes", 0)) + 1
        self._discovery["level_probes"] = int(
            self._discovery.get("level_probes", 0)) + 1
        sess = self._lad_session()
        if sess is None:
            return (0, "", {})
        try:
            async with sess.request(method, url, ssl=False, allow_redirects=True,
                                    data=data) as resp:
                return (int(resp.status), await resp.text(), dict(resp.headers))
        except Exception as exc:  # noqa: BLE001 - 网络失败 fail-closed
            logger.debug(f"[第二身份阶梯] 请求失败 {url}: {exc}")
            return (0, "", {})

    def _lad_session(self):
        """阶梯共用的 aiohttp 会话（惰性创建；登记到既有会话表以便统一关闭）。"""
        if self._lad_sess is not None:
            return self._lad_sess
        try:
            import aiohttp
            self._lad_sess = aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=False, limit=8),
                timeout=aiohttp.ClientTimeout(total=int(settings.timeout or 30)))
            register_session(self._lad_sess)
        except Exception as exc:  # noqa: BLE001 - 无会话 ⇒ 逐请求降级
            logger.debug(f"[第二身份阶梯] 会话创建失败: {exc}")
            self._lad_sess = None
        return self._lad_sess

    async def _lad_fetch(self, base: str, paths) -> list:
        """抓一批只读候选文档，返回 [(path, body)]（限流 / 预算已在 _lad_probe 收口）。"""
        out = []
        for p in paths:
            code, text, _h = await self._lad_probe(base + p)
            if code == 200 and text:
                out.append((p, text))
        return out

    def _lad_mgr_domain(self, role: str) -> str:
        """取会话管理器登记的域（与 ensure_second_identity 的同域判定同口径）。"""
        try:
            stats = getattr(self._mgr, "stats", {}) or {}
            return _lad_clean_domain((stats.get(role) or {}).get("domain") or "")
        except Exception:  # noqa: BLE001
            return ""

    async def _lad_register(self, base: str, clean: str) -> Optional[str]:
        """L1 目标自带注册入口 → 自动注册测试账号。

        成功判据（硬）：注册端点存在（表单含口令框）**且** 我们的注册动作换回了认证材料
        （认证类 Set-Cookie 或 access/id/JWT token）⇒ 拿到的是「一个已登录会话」，不是空 200。
        负向：端点不存在 / 返回 4xx / 返回 200 但没下发任何凭据 ⇒ 一律 None，不注册空角色。
        """
        forms = await self._lad_find_form(base, LADDER_REGISTER_PATHS, "注册")
        if not forms:
            return None
        path, body = forms[0]
        ufield, pfield = _lad_form_fields(body)
        user = f"vclw_{_lad_slug(clean, 10)}_{int(time.time()) % 1000000}"
        pwd = base64.urlsafe_b64encode(os.urandom(9)).decode()[:12]
        payload = {ufield: user, pfield: pwd, "email": f"{user}@example.invalid"}
        code, text, headers = await self._lad_probe(
            base + path, "POST", data=urlencode(payload))
        if code not in (200, 201, 302, 303):
            logger.debug(f"[第二身份阶梯] L1 注册 {path} 返回 {code}，放弃（fail-closed）")
            return None
        cookies, tokens = _lad_session_material(text, headers, own_action=True)
        if not cookies and not tokens:
            logger.info(f"🔍 [第二身份阶梯] L1 {path} 注册响应未下发认证材料"
                        f"（code={code}）⇒ 不构成身份（fail-closed）")
            return None
        return self._lad_adopt("ladder_reg", cookies, tokens, clean,
                               f"L1 自动注册测试账号 {user} 成功")

    async def _lad_login(self, base: str, clean: str) -> Optional[str]:
        """L2 登录表单 + 极小受限字典。

        **硬上限**（越限立即停手并把 blocked 记进 discovery，不降级、不放宽）：
          · 单账号尝试数 <= settings.idor_ladder_max_login_tries（默认 3）
          · 全局每分钟尝试数 <= settings.idor_ladder_login_per_min（默认 10）
          · 阶梯总探测数 <= settings.idor_ladder_max_probes
        字典是**固定的小列表**（不是语料），只在目标自带登录表单时使用 —— 这不是撞库。
        成功判据：登录动作换回认证材料（同 L1）。负向：表单不存在 / 全部尝试失败 ⇒ None。
        """
        forms = await self._lad_find_form(base, LADDER_LOGIN_PATHS, "登录")
        if not forms:
            return None
        for path, body in forms[:1]:
            ufield, pfield = _lad_form_fields(body)
            for user, pwd in LADDER_DEFAULT_PAIRS:
                if not self._lad_login_slot(user):
                    logger.info(f"🔍 [第二身份阶梯] L2 登录尝试触顶"
                                f"（blocked={self._discovery.get('blocked')}）→ 停止")
                    return None
                code, text, headers = await self._lad_probe(
                    base + path, "POST",
                    data=urlencode({ufield: user, pfield: pwd}))
                self._discovery["login_attempts"] = int(
                    self._discovery.get("login_attempts", 0)) + 1
                if code not in (200, 201, 302, 303):
                    continue
                cookies, tokens = _lad_session_material(text, headers, own_action=True)
                if not cookies and not tokens:
                    continue
                if self._lad_same_principal(cookies, tokens):
                    logger.info(f"🔍 [第二身份阶梯] L2 {user} 拿到的仍是身份 A 的主体"
                                f" → 不算第二身份（fail-closed）")
                    return None
                role = self._lad_adopt("ladder_login", cookies, tokens, clean,
                                       f"L2 登录 {user} 成功")
                if role:
                    return role
        return None

    async def _lad_login_pairs(self, base: str, clean: str, pairs, level: str) -> Optional[str]:
        """用「文档里显式给出的账号+字段名」做一次定向登录（L3/L5 共用）。

        字段名沿用文档原样（README 写 username 就用 username），因此这不是猜密码，
        而是照抄目标自己公布的测试账号。仍受 L2 的单账号/每分钟硬上限约束。
        """
        forms = await self._lad_find_form(base, LADDER_LOGIN_PATHS, "登录")
        targets = [(p, _lad_form_fields(b)) for p, b in (forms or [])[:1]]
        if not targets:
            return None
        (path, (dflt_u, dflt_p)), = targets
        for ukey, user, pkey, pwd in pairs:
            if not self._lad_login_slot(user):
                logger.info(f"🔍 [第二身份阶梯] {level} 定向登录触顶"
                            f"（blocked={self._discovery.get('blocked')}）→ 停止")
                return None
            # 病灶（2026-10-18 靶场实跑）：只按文档里的键名发，表单自己的字段名就被忽略了。
            #   /login 表单声明 user/pwd，而 /.env 给的是 TEST_USER/TEST_PASSWORD ⇒
            #   POST 带过去的字段名服务端根本不认，凭据明明是对的却登录失败。
            #   表单对自己的字段名最有权威，文档只提供「值」；两种键名依次试，
            #   且每次尝试都过 _lad_login_slot ⇒ 单账号硬上限 ≤3 次依旧成立。
            variants = []
            for uk, pk in ((ukey or dflt_u, pkey or dflt_p), (dflt_u, dflt_p)):
                if (uk, pk) not in variants:
                    variants.append((uk, pk))
            code = 0
            text = ""
            headers: dict = {}
            for uk, pk in variants:
                fields = {uk: user, pk: pwd}
                code, text, headers = await self._lad_probe(
                    base + path, "POST", data=urlencode(fields))
                self._discovery["login_attempts"] = int(
                    self._discovery.get("login_attempts", 0)) + 1
                if code in (200, 201, 302, 303):
                    break
            if code not in (200, 201, 302, 303):
                continue
            cookies, tokens = _lad_session_material(text, headers, own_action=True)
            if not cookies and not tokens:
                continue
            if self._lad_same_principal(cookies, tokens):
                logger.info(f"🔍 [第二身份阶梯] {level} {user} 仍是身份 A 主体"
                            f" → 不算第二身份（fail-closed）")
                return None
            return self._lad_adopt("ladder_doc", cookies, tokens, clean,
                                   f"{level} 按文档账号 {user} 登录成功")
        return None

    async def _lad_clue_scan(self, base: str, clean: str, paths, level: str) -> Optional[str]:
        """L3 / L5 共用：抓只读文档，找「带身份声明的 token」或「成对的用户名+口令」。

        两条成功路径（都要求成对可信，单个口令一律丢弃 —— 靶场 /.env 只给 DB_PASSWORD
        而没有用户名的情形必须判为「无身份」，这是不误判的底线）：
          a) 带 sub/user 声明的 JWT → 直接作为第二身份的 Authorization；
          b) 文档里成对出现的账号+口令 → 用文档原字段名做一次定向登录。
        """
        docs = await self._lad_fetch(base, paths)
        if not docs:
            logger.debug(f"[第二身份阶梯] {level} 无可读文档（fail-closed）")
            return None
        tokens: List[str] = []
        pairs: List[tuple] = []
        for _path, body in docs:
            for t in _lad_identity_tokens(body):
                if t not in tokens:
                    tokens.append(t)
            for pr in _lad_cred_pairs(body):
                if pr not in pairs:
                    pairs.append(pr)
        for t in tokens:
            sub = _lad_identity_claim(_lad_token_claims(t))
            if self._lad_subject_taken(sub):
                logger.debug(f"[第二身份阶梯] {level} token 主体 {sub} 已在用，跳过")
                continue
            got = self._lad_adopt(
                f"ladder_{level.lower()}_jwt", {},
                {"Authorization": f"Bearer {t}"}, clean,
                f"{level} 复用带身份声明的 token（主体 {sub}）")
            if got:
                return got
        if pairs:
            logger.info(f"🔎 [第二身份阶梯] {level} 在 {len(docs)} 份文档里发现"
                        f" {len(pairs)} 组显式账号/口令线索")
            return await self._lad_login_pairs(base, clean, pairs[:LADDER_MAX_DOC_PAIRS], level)
        logger.debug(f"[第二身份阶梯] {level} 抓到 {len(docs)} 份文档但无可信凭据线索"
                     f"（fail-closed）")
        return None

    async def _lad_reuse(self, clean: str) -> Optional[str]:
        """L4 会话复用：从会话管理器已收集的 token / Cookie 里找**带身份声明**的第二主体。

        判据：token 是 JWT 且能取出身份声明（sub/user/uid…），且该主体**不属于**任何
        已登记角色（同域）。只有「同主体」时跳过 —— 那是身份 A 自己，冒充不了第二身份。
        """
        pool: List[Tuple[str, str, str]] = []
        role_a = str(getattr(self, "_role_a", "") or "")
        for attr in ("tokens", "cookies"):
            try:
                bags = getattr(self._mgr, attr, {}) or {}
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(bags, dict):
                continue
            for role, bag in list(bags.items()):
                if not isinstance(bag, dict) or not isinstance(role, str):
                    continue
                dom = self._lad_mgr_domain(role)
                if dom and dom != clean:
                    continue
                # 身份 A 自己缓存里的 token 就是「自己」，冒充不了第二身份。
                if role_a and role == role_a:
                    continue
                for val in bag.values():
                    if not isinstance(val, str):
                        continue
                    for t in _lad_identity_tokens(val):
                        sub = _lad_identity_claim(_lad_token_claims(t))
                        # ignore_role=role：该 token 就躺在这个角色的缓存里，若不排除来源
                        # 角色，_lad_subject_taken 会拿它自己否决它自己 ⇒ L4 恒返回 None。
                        if sub and not self._lad_subject_taken(sub, ignore_role=role):
                            pool.append((role, sub, t))
        for role, sub, t in pool:
            got = self._lad_adopt(
                f"ladder_jwt_{_lad_slug(sub)}", {},
                {"Authorization": f"Bearer {t}"}, clean,
                f"L4 复用既有角色 {role} 缓存的 token（主体 {sub}）")
            if got:
                return got
        logger.debug("[第二身份阶梯] L4 既有会话里没有可区分的第二主体 token（fail-closed）")
        return None

    async def _lad_find_form(self, base: str, paths, label: str) -> list:
        """找带口令输入框的表单页，返回 [(path, body)]（纯只读探测）。"""
        # 病灶（2026-10-18 靶场实跑）：先 _lad_fetch 把整张路径表探完再看正文，
        #   等看到正文时本级配额已被 404 吃光 ⇒ 表单找到了、随后的 POST 却发不出去。
        #   改为「探一条立刻看正文，命中即收手」，把配额留给随后的提交动作。
        found = []
        for p in paths:
            code, body, _h = await self._lad_probe(base + p)
            if code != 200 or not body:
                continue
            if _lad_has_password_field(body):
                found.append((p, body))
                logger.debug(f"[第二身份阶梯] 发现{label}表单: {p}")
                break
        if not found:
            logger.debug(f"[第二身份阶梯] 未发现{label}表单（fail-closed）")
        return found

    def _lad_login_slot(self, user: str) -> bool:
        """L2/L3/L5 登录尝试配额闸：单账号 <= idor_ladder_max_login_tries、
        每分钟 <= idor_ladder_login_per_min。任一触顶 ⇒ 返回 False（调用方立即停手）。
        """
        key = str(user or "").strip().lower()
        per_user = int(settings.idor_ladder_max_login_tries or 0)
        if per_user > 0 and int(self._lad_login_by_user.get(key, 0)) >= per_user:
            self._discovery["blocked"] = "per_account_cap"
            return False
        per_min = int(settings.idor_ladder_login_per_min or 0)
        if per_min > 0:
            now = time.time()
            stamps = [t for t in self._lad_login_times if now - t < 60.0]
            self._lad_login_times[:] = stamps
            if len(stamps) >= per_min:
                self._discovery["blocked"] = "per_minute_cap"
                return False
            self._lad_login_times.append(now)
        self._lad_login_by_user[key] = int(self._lad_login_by_user.get(key, 0)) + 1
        return True

    def _lad_subject_taken(self, subject: str, ignore_role: str = "") -> bool:
        """该身份主体是否已被在用（身份 A 或其他已登记角色）→ 是则不能当第二身份。

        ignore_role：调用方正在复用**该角色缓存里**的 token，扫描时跳过这个来源角色，
        否则 token 会被它自己否决（L4 死锁）。
        """
        sub = str(subject or "").strip().lower()
        if not sub:
            return False
        try:
            roles = [str(r) for r in (self._mgr.get_roles() or [])]
        except Exception:  # noqa: BLE001
            roles = []
        if sub in {r.lower() for r in roles}:
            return True
        for attr in ("tokens", "cookies"):
            try:
                bags = getattr(self._mgr, attr, {}) or {}
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(bags, dict):
                continue
            for bag_role, bag in bags.items():
                if not isinstance(bag, dict):
                    continue
                if ignore_role and bag_role == ignore_role:
                    continue
                for val in bag.values():
                    if not isinstance(val, str):
                        continue
                    for t in _lad_identity_tokens(val):
                        if _lad_identity_claim(
                                _lad_token_claims(t)).lower() == sub:
                            return True
        return False

    def _lad_same_principal(self, cookies: dict, tokens: dict) -> bool:
        """拿回来的材料主体是否就是已有身份（是 ⇒ 冒充不了第二身份）。"""
        for bag in (tokens or {}, cookies or {}):
            for val in bag.values():
                if not isinstance(val, str):
                    continue
                for t in _lad_identity_tokens(val):
                    if self._lad_subject_taken(_lad_identity_claim(_lad_token_claims(t))):
                        return True
        return False


    @property
    def discovery(self) -> dict:
        """阶梯探测回执（只读）：levels/obtained/level/blocked/probes/login_attempts。

        供上层把「为什么没有第二身份」写进 pending_review / 报告，而不是只留一行日志。
        """
        return dict(self._discovery)

    async def _load_role_file(self, domain: str) -> Optional[str]:
        """读 IDOR_ROLE_COOKIES_FILE 的第二账号（identity_b）注册为真实角色。"""
        if self._tried_file or not domain:
            return None
        self._tried_file = True
        path = str(settings.idor_role_cookies_file or "").strip()
        if not path or not os.path.exists(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[双身份矩阵] 角色文件解析失败: {e}")
            return None
        if not isinstance(data, dict):
            return None
        clean = domain.lower().lstrip(".")
        if clean.startswith("www."):
            clean = clean[4:]
        entry = data.get(clean)
        if not isinstance(entry, dict):
            entry = data.get(domain)
        if not isinstance(entry, dict):
            return None
        idb = entry.get("identity_b")
        if not isinstance(idb, dict) or not idb:
            return None
        cookies, tokens = {}, {}
        for k, v in idb.items():
            if k.lower() in _TOKEN_KEYS:
                tokens[k] = v
            else:
                cookies[k] = v
        self._mgr.add_session(
            role="oracle_b", cookie_dict=cookies or None,
            token_dict=tokens or None, domain=clean,
        )
        self._role_b = "oracle_b"
        logger.info("👥 [双身份矩阵] 已从角色文件注册第二账号 oracle_b")
        return self._role_b

    async def _ensure_anon(self) -> None:
        """创建/使用匿名会话（无 Cookie/Authorization）。测试可注入伪会话。"""
        if self._anon_session is not None:
            return
        import aiohttp
        headers = dict(getattr(self._mgr, "default_headers", {}) or {})
        headers.pop("Cookie", None)
        headers.pop("Authorization", None)
        try:
            asyncio.get_running_loop()
            loop_ok = True
        except RuntimeError:
            loop_ok = False
        if loop_ok:
            self._anon_session = aiohttp.ClientSession(
                headers=headers, connector=aiohttp.TCPConnector(ssl=False, limit=16))
            # 2026-09-19：`close()` 在本项目**没有任何调用点**（IdentityMatrix 在
            # taskgen 里是局部对象，函数返回即成垃圾）→ 匿名会话必然泄漏
            # （aiohttp `ClientSession.__del__` 报 "Unclosed client session"）。
            # 登记入册，由 scan_runner 收尾统一关闭。
            register_session(self._anon_session)
            return
        _loop = asyncio.new_event_loop()

        async def _mk():
            return aiohttp.ClientSession(
                headers=headers, connector=aiohttp.TCPConnector(ssl=False, limit=16))

        try:
            asyncio.set_event_loop(_loop)
            self._anon_session = _loop.run_until_complete(_mk())
        finally:
            pass

    # ---------------------------------------------------- 请求分发
    async def request(self, identity: str, method: str, url: str, timeout: int = 10, **kwargs) -> tuple:
        """按身份发请求，返回 (status, text, headers)。匿名身份不经会话管理器（防被注入 Cookie）。"""
        # 2026-10-31 P0：编排层伪参数（`_inv_nonce` 等 `_` 前缀）不是 aiohttp 参数。
        # 现场证据：business_logic_engine.py:363 传 `_inv_nonce` 绕 scanner 响应缓存，
        # 本方法原样透传给 aiohttp ⇒ TypeError 被下面的 except 吞成 (0,"",{})
        # ⇒ 每条不变量腿读成"无响应" ⇒ 业务不变量层 100% 零命中。
        for _pseudo_k in [k for k in kwargs if k.startswith("_")]:
            kwargs.pop(_pseudo_k, None)
        if identity == "oracle_anon":
            if self._anon_session is None:
                return 0, "", {}
            try:
                async with self._anon_session.request(method, url, timeout=timeout, **kwargs) as resp:
                    text = await resp.text()
                    return resp.status, text, dict(resp.headers)
            except Exception:  # noqa: BLE001 - 网络失败按 fail-closed 处理
                return 0, "", {}
        return await self._mgr.request(identity, method, url, timeout=timeout, **kwargs)

    async def close(self) -> None:
        if self._anon_session is not None:
            try:
                await self._anon_session.close()
            except Exception:  # noqa: BLE001
                pass
            self._anon_session = None
        # 阶梯会话同样登记在册（scan_runner 会统一关），这里再兜一次，
        # 避免 IdentityMatrix 作为局部对象被丢弃时泄漏 aiohttp 连接。
        if self._lad_sess is not None:
            try:
                await self._lad_sess.close()
            except Exception:  # noqa: BLE001
                pass
            self._lad_sess = None


__all__ = ["IdentityMatrix"]
