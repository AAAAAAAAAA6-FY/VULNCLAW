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
import json
import os
from typing import List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import register_session

_TOKEN_KEYS = ("authorization", "x-api-key", "x-auth-token", "api-key")


class IdentityMatrix:
    """双会话差分所需的最小身份视图（持有会话管理器引用，不复制其状态）。"""

    def __init__(self, session_mgr, anon_session=None):
        self._mgr = session_mgr
        self._anon_session = anon_session   # 可为测试注入的伪会话
        self._role_a: Optional[str] = None
        self._role_b: Optional[str] = None
        self._anon = False
        self._tried_file = False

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
    async def ensure_second_identity(self, domain: str = "") -> Optional[str]:
        """解析并固化 A/B 双身份。返回身份 B role；不可用返回 None（fail-closed）。"""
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
            return None
        _others = [r for r in roles if r != self._role_a]
        if _others:
            self._role_b = _others[0]
            logger.info(f"👥 [双身份矩阵] 双身份就绪: A={self._role_a} B={self._role_b}")
            return self._role_b
        _b_file = await self._load_role_file(domain)
        if _b_file is not None:
            return _b_file
        if settings.idor_anon_pair:
            await self._ensure_anon()
            if self._anon_session is not None:
                self._role_b = "oracle_anon"
                self._anon = True
                logger.info("👤 [双身份矩阵] 无真实第二身份，启用匿名身份兜底")
                return self._role_b
        logger.info("ℹ️ [双身份矩阵] 无可用第二身份（fail-closed，不降级猜测）")
        return None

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


__all__ = ["IdentityMatrix"]
