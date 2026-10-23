# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/auth_helper.py
# 合并 interactive.py + login.py

import sys
import re
import os
import tempfile
import requests
from vulnclaw.core.settings import settings
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from typing import Dict, List

LOGIN_TIMEOUT = settings.auth_login_timeout
# 2026-10-04：TLS 证书校验开关（见 config/settings.py::tls_verify）。默认 False = 维持
# 历史行为（面向自签名靶机）；VULNCLAW_TLS_VERIFY=1 可开启严格校验。
# 在模块加载时读一次，避免每次请求都解析环境变量。
# ⚠️ 直接读 settings.tls_verify（不用 getattr 兜底）——字段遗漏应当**响亮失败**，
# 静默回落 False 会让"用户开了严格校验"变成"没开"，且无人察觉。
TLS_VERIFY = bool(settings.tls_verify)

# ---------- 原 interactive.py ----------


def parse_cookie_string(cookie_str: str) -> Dict[str, str]:
    cookie_str = re.sub(r'^Cookie:\s*', '', cookie_str, flags=re.IGNORECASE)
    parts = re.split(r'[;\n]', cookie_str)
    cookies = {}
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if '=' in part:
            key, value = part.split('=', 1)
            cookies[key.strip()] = value.strip()
    return cookies


def verify_cookie_sync(domain: str, cookies: Dict[str, str]) -> bool:
    if not cookies:
        return False
    cookie_str = "; ".join([f"{k}={v}" for k, v in cookies.items()])
    headers = {"Cookie": cookie_str, "User-Agent": "Mozilla/5.0"}
    test_urls = [
        f"https://{domain}/dashboard",
        f"https://{domain}/api/me",
        f"https://{domain}/profile",
        f"https://{domain}/",
    ]
    for url in test_urls:
        try:
            resp = requests.get(url, headers=headers, timeout=10, verify=TLS_VERIFY)
            if resp.status_code in (401, 403):
                continue
            text = resp.text.lower()
            if 'login' not in text and 'sign in' not in text and '请登录' not in text:
                return True
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            continue
    return False


def _stdin_is_usable() -> bool:
    """stdin 是否可安全交互（2026-10-23 r27-stdin：isatty 在 ConPTY 下不可信）。

    与 `runners/scan_runner._stdin_is_usable` 同源判据；此处内联避免 core → runners 反向依赖。
    """
    for _k in ("VULNCLAW_NONINTERACTIVE", "CI", "GITHUB_ACTIONS", "TF_BUILD"):
        if str(os.environ.get(_k, "")).strip().lower() in ("1", "true", "yes"):
            return False
    try:
        if sys.stdin is None or sys.stdin.closed:
            return False
        return bool(sys.stdin.isatty())
    except (ValueError, OSError):
        return False

def get_accounts_interactive(default_domain: str) -> List[Dict]:
    print("\n" + "=" * 60)
    print("🍪 请输入两个账户的 Cookie 信息（用于越权测试）")
    print("=" * 60)
    print(f"默认域名: {default_domain}（可直接回车使用）")
    print("如果您的 Cookie 属于其他子域，请手动输入（如 console.neon.tech）")
    print("每个账户只需粘贴 Cookie 字符串即可。\n")
    sys.stdout.flush()

    if not _stdin_is_usable():
        print("ℹ️ 非交互环境（stdin 不是可用终端），跳过双账户 Cookie 输入，改走单会话模式")
        return []
    accounts = []
    role_names = ["用户A", "用户B"]

    for i in range(2):
        print(f"\n--- 请输入 {role_names[i]} 的 Cookie ---")
        sys.stdout.flush()
        domain = input(f"请输入该账户对应的域名（直接回车使用 {default_domain}）: ").strip()
        if not domain:
            domain = default_domain

        print("请粘贴该账户的 Cookie 字符串（从浏览器请求头复制，可含 'Cookie:' 前缀）:")
        sys.stdout.flush()
        cookie_str = sys.stdin.readline().strip()
        if not cookie_str:
            if i == 0:
                print("❌ 至少需要第一个账户的 Cookie，请重新启动。")
                sys.exit(1)
            else:
                print("跳过第二账户。")
                break

        cookies = parse_cookie_string(cookie_str)
        if not cookies:
            print("❌ 无法解析 Cookie，请检查格式。")
            continue

        print(f"⏳ 正在验证 {domain} 的 Cookie...")
        sys.stdout.flush()
        if verify_cookie_sync(domain, cookies):
            print("✅ Cookie 验证通过！")
        else:
            print("⚠️  Cookie 验证失败（可能无法访问认证接口），但会继续使用。")

        accounts.append({
            "domain": domain,
            "cookies": cookies,
            "role": f"user{i + 1}"
        })
        print(f"✅ {role_names[i]} 的 Cookie 已保存。")

        if i == 0:
            add_second = input("\n是否添加第二个账户？(y/n，默认 n): ").strip().lower()
            if add_second != 'y':
                break

    if not accounts:
        print("❌ 未获取任何有效 Cookie，退出。")
        sys.exit(1)

    return accounts


# ---------- 原 login.py ----------
def auto_login(target, username, password, login_url=None):
    if not username or not password:
        print("❌ 用户名或密码为空")
        return None

    if login_url is None:
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        possible_paths = ['/login', '/signin', '/auth/login', '/user/login', '/admin/login']
        for path in possible_paths:
            test_url = urljoin(base, path)
            try:
                r = requests.get(test_url, timeout=LOGIN_TIMEOUT, verify=TLS_VERIFY)
                if r.status_code == 200 and ('login' in r.text.lower() or 'sign in' in r.text.lower()):
                    login_url = test_url
                    print(f"[+] 发现登录页面: {login_url}")
                    break
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        if login_url is None:
            print("❌ 未自动检测到登录页面，请手动指定 --login-url")
            return None
    else:
        if not login_url.startswith('http'):
            login_url = urljoin(target, login_url)

    print(f"[*] 登录目标: {login_url}")

    # 2026-10-04：修复 Session 泄漏。原先 `session = requests.Session()` 建在 try 内，
    # 而本函数有 **4 条 return 路径**（无法访问登录页 / 登录失败 / 无 Cookie / 成功）
    # 且**从不 close()**，也没走 `with` ⇒ 每调用一次自动登录就**泄漏一个连接池**
    # （含keep-alive socket）。多目标批量扫描时线性累积。
    # 用 finally 兜住所有返回路径；`session` 提到 try 外，保证 except 时也已定义。
    session = None
    try:
        session = requests.Session()
        resp = session.get(login_url, timeout=LOGIN_TIMEOUT, verify=TLS_VERIFY)
        if resp.status_code != 200:
            print(f"❌ 无法访问登录页面: {resp.status_code}")
            return None

        soup = BeautifulSoup(resp.text, 'html.parser')
        form = soup.find('form')
        if not form:
            print("⚠️  未找到登录表单，尝试直接 POST（可能失败）")
            post_data = {'username': username, 'password': password}
        else:
            post_data = {}
            for inp in form.find_all('input'):
                name = inp.get('name')
                value = inp.get('value', '')
                if name:
                    if name.lower() in ('username', 'user', 'email'):
                        post_data[name] = username
                    elif name.lower() in ('password', 'pass'):
                        post_data[name] = password
                    else:
                        post_data[name] = value
            action = form.get('action')
            if action:
                if not action.startswith('http'):
                    action = urljoin(login_url, action)
                login_url = action

        print(f"[*] 提交登录请求至: {login_url}")

        # 2026-10-04：提交**凭证**前显式告知证书校验状态。
        # 此前这里硬编码 verify=False 且**静默**——用户无从得知用户名/密码
        # 是在一条可被中间人劫持的信道上传输的。默认仍为 False（自签靶机是本项目
        # 主场景，改 True 会让内网靶机直接连不上），但可通过 VULNCLAW_TLS_VERIFY=1 收紧。
        if not TLS_VERIFY:
            print("⚠️  证书校验已关闭（VULNCLAW_TLS_VERIFY=1 可开启）："
                  "本次登录凭证可被中间人截获，仅在授权测试环境使用")

        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
        login_resp = session.post(login_url, data=post_data, headers=headers, timeout=LOGIN_TIMEOUT, verify=TLS_VERIFY)

        if login_resp.status_code in (301, 302) and 'location' in login_resp.headers:
            print("[+] 登录成功（重定向）")
        elif login_resp.status_code == 200 and ('login' not in login_resp.text.lower() and 'sign in' not in login_resp.text.lower()):
            print("[+] 登录成功（页面内容判断）")
        else:
            print(f"⚠️  登录可能失败，状态码: {login_resp.status_code}")
            if 'error' in login_resp.text.lower() or 'invalid' in login_resp.text.lower():
                print("[-] 登录失败，请检查用户名/密码或网站结构")
                return None

        cookies = session.cookies.get_dict()
        if not cookies:
            print("❌ 未获取到任何 Cookie")
            return None

        fd, temp_path = tempfile.mkstemp(suffix='.txt', prefix='cookie_', text=True)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            for k, v in cookies.items():
                f.write(f"{k}={v}\n")
        print(f"[+] 自动登录成功，Cookie 已保存至: {temp_path}")
        print(f"    Cookie 条目数: {len(cookies)}")
        return temp_path

    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        print(f"❌ 自动登录异常: {e}")
        return None
    finally:
        # 见上方说明：覆盖全部 4 条 return 路径
        if session is not None:
            try:
                session.close()
            except Exception:  # noqa: BLE001 -关闭失败绝不能盖掉真实返回值/异常
                pass


def cleanup_temp_file(filepath):
    if filepath and os.path.exists(filepath):
        try:
            os.unlink(filepath)
            print(f"[✓] 已清理临时 Cookie 文件: {filepath}")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            print(f"⚠️  清理临时文件失败: {e}")


# ============================================================
# 导出
# ============================================================
__all__ = [
    'parse_cookie_string',
    'verify_cookie_sync',
    'get_accounts_interactive',
    'auto_login',
    'cleanup_temp_file'
]
