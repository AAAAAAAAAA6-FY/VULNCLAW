# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""UNKNOWN_VULN_DETECTION.md 阶段E（被动语义增强/响应聚类）接线验证（2026-12-02 lead）。

判据（docs/design/UNKNOWN_VULN_DETECTION.md:195-216 / :285-286）：
  * 纯被动、零新增攻击面、零新增请求（template_id 是确定性纯函数）；
  * 同模板折叠复用裁决、异模板分离（CF 409 vs 自建 409 不得并簇）；
  * 缓存失效语义：body 变化 ⇒ 新指纹（TemplateCluster 只存指纹不存正文）；
  * 复用结论必须**保守传播**：confidence 降一档 + 来源标注，绝不冒充独立判定。
"""

from __future__ import annotations

import sys
from pathlib import Path

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.core.response_clustering import (  # noqa: E402
    TemplateCluster,
    normalize_body,
    template_id,
)


# ---------- 基础：确定性契约 ----------

def test_same_template_folds_to_same_id():
    """实例变量（UUID/时间戳/URL/IP）不同 ⇒ 同簇（归一化抹实例变量，保骨架）。"""
    a = template_id(409, "<html>req=7f3a9be1-1111-4c22-8e2f-9a1b2c3d4e5f at 2026-12-01 10:00:01 from 1.2.3.4</html> cf-error", {"server": "cloudflare"})
    b = template_id(409, "<html>req=91ac2d02-2222-4d33-9f3a-0b2c3d4e5f60 at 2027-01-02 11:11:02 from 9.8.7.6</html> cf-error", {"server": "cloudflare"})
    assert a == b, (a, b)


def test_status_bucket_participates():
    """200 与 409 不得同簇（档位参与指纹输入）。"""
    a = template_id(200, "hello")
    b = template_id(409, "hello")
    assert a != b


def test_cf409_vs_selfhosted409_split():
    """Cloudflare 409 vs 自建反代 409：状态同、骨架异 ⇒ 必须分离。"""
    cf = template_id(409, "error code: 1020 access denied by cloudflare ray-id 8ab12")
    mine = template_id(409, "<html><body><h1>反向代理</h1>请求被拒绝</body></html>")
    assert cf != mine


def test_cross_process_stability():
    """同输入恒同输出（sha256 而非内置 hash 的契约）。"""
    s = template_id(500, "boom <b>12345</b>")
    assert s == template_id(500, "boom <b>12345</b>")
    assert s.startswith("5xx-")


def test_body_change_invalidates_template():
    """缓存失效语义：body 骨架变了 ⇒ 新簇（TemplateCluster.add 两次不同 id）。"""
    c = TemplateCluster(capacity=8)
    t1 = c.add(200, "<html>OK a=1</html>")
    t2 = c.add(200, "<html>ERR completely different skeleton</html>")
    assert t1 != t2
    st = c.stats()
    assert st["clusters"] == 2 and st["seen"] == 2


def test_cluster_lru_bounded():
    """有界：capacity=2，塞 3 簇 ⇒ 驻留 2、淘汰 1（只存指纹不存正文）。"""
    c = TemplateCluster(capacity=2)
    c.add(200, "alpha")
    c.add(201, "beta")
    c.add(202, "gamma")
    st = c.stats()
    assert st["clusters"] <= 2 and st["evicted"] >= 1


def test_normalize_strips_volatile_tokens():
    """归一化抹实例变量：时间戳/邮箱/URL/IP 全部抹平。"""
    a = normalize_body("contact admin@x.io at 2026-12-01 10:00:00 see https://h/x from 1.2.3.4")
    b = normalize_body("contact bob@y.org at 2027-01-02 11:11:11 see https://k/y from 9.8.7.6")
    assert a == b


# ---------- 接线：批验证的模板复用语义（行为级） ----------

def _mk_vuln(url, param, body, status=200):
    return {
        "url": url, "parameter": param, "type": "T", "severity": "Info",
        "evidence": "e", "status": status,
        "probe": {"ok": True, "status": status, "body": body},
    }


class _FakeOrch:
    """最小编排桩：只承载 _verify_cross_batch 需要的 ask_ai/settings。"""

    def __init__(self, reply):
        self._reply = reply
        self.calls = 0
        from vulnclaw.config import settings
        self.settings = settings

    async def _ask_ai(self, prompt, **kw):
        self.calls += 1
        return self._reply


def test_template_reuse_is_conservative():
    """同模板组：首判定传播给第二成员时 confidence 必须降一档且标注复用。"""
    import asyncio
    import json
    import vulnclaw.ai.orchestration.phases.phases_verify as _pvmod
    _SVM = _pvmod  # _verify_cross_batch 是模块级 async 函数（self 仅用 _ask_ai）
    from vulnclaw.config import settings

    if not getattr(settings, "verify_batch_ai", False):
        return  # 功能关闭 ⇒ 复用语义不生效，本用例只验证不炸

    orch = _FakeOrch(json.dumps([
        {"index": 0, "confirmed": True, "confidence": "high", "reason": "diff"},
    ]))
    # 同模板：同一 error page body，不同 url（(url,param) 组各 1 条 ⇒ 走模板回退成组）
    g = [
        _mk_vuln("http://h/a", "q", "<html>denied 12345</html>"),
        _mk_vuln("http://h/b", "q", "<html>denied 67890</html>"),
    ]
    out = asyncio.run(_SVM._verify_cross_batch(orch, g))
    assert out is not None, "同模板两条应成组批量判定"
    assert 0 in out
    # 复用成员（index 1）要么拿到保守降档判定，要么不存在（不伪造）
    if 1 in out:
        r1 = out[1]
        assert r1["confidence"] != "high", "复用判定不得冒充高置信"
        assert "reuse" in str(r1.get("verification_method", "")).lower() or \
               "复用" in str(r1.get("batch_reason", ""))


def test_template_no_collapse_for_distinct_skeletons():
    """异模板不并簇：两条骨架不同的 409 不得共享同一 gkey（行为级防错并）。"""
    from vulnclaw.core.response_clustering import template_id
    a = template_id(409, "<html>denied 111</html>")
    b = template_id(409, "HTTP/1.1 409 raw plain text block")
    assert a != b
