#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""模型健康检查：实测每个已配置模型是否"顶得住"。

用法：
    python scripts/check_model_health.py

覆盖两类来源：
  1. `AI_MODEL_CONFIGS`（直连厂商：zhipu / aliyun …），配合 `AI_MODEL_ALIASES` 的模型名
  2. `REMOTE_AGENTS`（外接模型池，含 OpenRouter 免费模型）

判据：HTTP 200 且能解析出 choices ⇒ ✅ 可用；402/401 ⇒ 余额/鉴权问题；
其余按状态码与错误摘要标记。token 一律不打印。

退出码：0=至少 1 个可用；1=全部不可用。
"""
import io
import json
import os
import re
import sys

import requests

# Windows 控制台默认 GBK，直接 print emoji/中文会 UnicodeEncodeError —— 强制 UTF-8
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:  # noqa: BLE001
    pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV = os.path.join(ROOT, '.env')

# 供应商 → 模型名族（用于把 AI_MODEL_ALIASES 里的模型归到对应厂商）
_FAMILY = {
    'zhipu': ('glm',),
    'aliyun': ('qwen',),
}
# 兜底模型名（AI_MODEL_ALIASES 未覆盖时的默认探测目标）
_FALLBACK_MODEL = {
    'zhipu': 'glm-4-flash',
    'aliyun': 'qwen-plus-2025-07-28',
}
TIMEOUT = 30


def _load_env():
    if not os.path.exists(ENV):
        print('未找到 .env: %s' % ENV)
        sys.exit(1)
    return io.open(ENV, encoding='utf-8', errors='replace').read()


def _env_json(txt, key):
    m = re.search(r'^[A-Za-z_]*%s=(.*)$' % re.escape(key), txt, re.M)
    if not m:
        return None
    try:
        return json.loads(m.group(1).strip())
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断健康探测
        return None


def _env_json_allow_commented(txt, key):
    """读取某个 JSON 型配置；若当前行被注释掉（以 # 开头）也一并解出来。"""
    for line in txt.splitlines():
        s = line.strip()
        if key not in s:
            continue
        payload = re.sub(r'^[A-Za-z_]*%s\s*=\s*' % re.escape(key), '', s.lstrip('#').strip())
        try:
            return json.loads(payload), s.startswith('#')
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断健康探测
            continue
    return None, False


def _probe(base_url, key, model, label):
    try:
        r = requests.post(
            base_url.rstrip('/') + '/chat/completions',
            headers={'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'},
            json={'model': model, 'messages': [{'role': 'user', 'content': 'ping'}],
                  'max_tokens': 8},
            timeout=TIMEOUT)
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断健康探测
        return False, 'ERR', repr(e)[:80]
    if r.status_code == 200:
        try:
            body = r.json()
            if body.get('choices'):
                return True, '200', ''
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断健康探测
            pass
        return False, '200但无choices', r.text[:80]
    try:
        detail = r.json()
        msg = str(detail.get('message') or detail.get('error') or detail)[:90]
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断健康探测
        msg = r.text[:90]
    return False, str(r.status_code), msg


def main():
    txt = _load_env()
    cfg = _env_json(txt, 'AI_MODEL_CONFIGS') or {}
    aliases = _env_json(txt, 'AI_MODEL_ALIASES') or {}
    alias_models = [str(v) for v in aliases.values()]

    targets = []

    # 1) 直连厂商
    for prov, c in cfg.items():
        base = c.get('base_url') or ''
        key = c.get('api_key') or ''
        if not base or not key:
            continue
        fams = _FAMILY.get(prov, ())
        models = [m for m in alias_models
                  if any(m.lower().startswith(f) for f in fams)] or []
        if _FALLBACK_MODEL.get(prov) and _FALLBACK_MODEL[prov] not in models:
            models.append(_FALLBACK_MODEL[prov])
        for m in models:
            targets.append(('cfg:%s' % prov, base, key, m))

    # 2) 外接模型池
    agents, commented = _env_json_allow_commented(txt, 'REMOTE_AGENTS')
    if agents:
        if commented:
            print('⚠️ REMOTE_AGENTS 当前处于注释状态（未启用）\n')
        for a in agents:
            url = (a.get('url') or '').rstrip('/')
            token = a.get('token') or ''
            model = a.get('model') or ''
            if not url or not model:
                continue
            targets.append(('agent:%s' % a.get('name', '?'),
                            url + ('/v1' if not url.endswith('/v1') else ''),
                            token, model))

    print('=' * 78)
    print('模型健康检查（共 %d 个探测目标）' % len(targets))
    print('=' * 78)
    ok = []
    for label, base, key, model in targets:
        good, status, msg = _probe(base, key, model, label)
        flag = '✅' if good else '❌'
        print('%-4s %-26s %-42s %-5s %s' % (flag, label, model[:42], status, msg))
        if good:
            ok.append((label, model))

    print('-' * 78)
    print('可用模型: %d / %d' % (len(ok), len(targets)))
    for label, model in ok:
        print('   ✅ %-26s %s' % (label, model))
    if len(ok) >= 4:
        print('\n✅ 可用数量 ≥4，足以支撑 4-AI 投票。')
    else:
        print('\n⚠️ 可用数量 <4，不足以支撑 4-AI 投票，需补充可用模型。')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
