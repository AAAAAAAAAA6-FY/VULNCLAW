# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/exposure_fingerprint_engine.py
"""通用中间件/平台未授权暴露检测引擎（引擎合并样板）。

背景：middleware_exposure_engines.py 中 Nacos / Solr / Confluence 三个引擎是
**同一套骨架**——「指纹路径 + 正则 → 命中 → 探测未授权面 → 正则匹配 → 出
finding」，差异只在路径、正则与文案。评审建议"砍掉 70% 引擎"，但直接删会丢
覆盖（且经盘点确认：零命中是靶场覆盖偏差，不是引擎无用）。

正确做法是把差异抽成**规则数据**，用一个通用引擎消费：

  - 规则数据：core/data/exposure_rules.yaml（新增中间件只需加一条 YAML）
  - 检测语义：与三个旧引擎**逐字一致**（同路径、同正则、同 severity/cvss/文案）
  - finding 字段：type 取 title，与旧引擎完全一致 → 验证链 / 去重 / 报告零回归

双跑期约定：旧引擎与本引擎**并存**，对比 finding 完全一致后再下线旧引擎，
在此之前不得删除任何旧引擎（质量红线）。

用法（引擎自动发现，无需手工登记）：
    引擎名为 exposure_fingerprint，由 scanner 的 glob 自动发现注册。
"""
import os
import re
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine

_RULES_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "core", "data", "exposure_rules.yaml",
)

_RULES_CACHE: Optional[List[Dict]] = None


def load_exposure_rules(path: str = "") -> List[Dict]:
    """加载暴露检测规则并预编译正则。

    任何加载失败（缺文件 / YAML 语法错 / 正则非法）都返回空列表并告警，
    **绝不抛异常阻断扫描**（fail-safe）。
    """
    global _RULES_CACHE
    if _RULES_CACHE is not None and not path:
        return _RULES_CACHE
    p = path or _RULES_PATH
    try:
        import yaml  # Local import: This module should not fail due to missing dependencies when scanned by glob

        with open(p, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        rules = [r for r in (data.get("rules") or []) if isinstance(r, dict)]
        for r in rules:
            fp = r.get("fingerprint") or {}
            if isinstance(fp, dict) and fp.get("pattern"):
                fp["_re"] = re.compile(fp["pattern"], re.I)
            for pr in r.get("probes") or []:
                if isinstance(pr, dict) and pr.get("pattern"):
                    pr["_re"] = re.compile(pr["pattern"], re.I)
        if not path:
            _RULES_CACHE = rules
        logger.debug(f"[ExposureFingerprint] 已加载 {len(rules)} 条暴露规则")
        return rules
    except Exception as exc:  # noqa: BLE001 - Rule loading failure only affects this engine
        logger.warning(f"[ExposureFingerprint] 规则加载失败（该引擎跳过）: {exc}")
        return []


class ExposureFingerprintEngine(BaseEngine):
    """规则驱动的中间件/平台未授权暴露检测（合并 nacos/solr/confluence 等）。"""

    name = "exposure_fingerprint"
    description = "通用中间件/平台未授权暴露检测（规则驱动）"
    # —— 模式C（2026-11-23 接线 7 个同事实模板，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = (
        "nacos-auth-bypass", "nacos-authentication-bypass", "nacos-info-leak",
        "solr-admin-query", "solr-panel-exposure",
        "prometheus-metrics", "prometheus-log",
    )
    NUCLEI_REQUIRED_SLICES = ("http/exposed-panels", "http/misconfiguration", "http/exposures")

    def __init__(self, *args, **kwargs):
        self._rules_path = kwargs.pop("rules_path", "")
        super().__init__(*args, **kwargs)

    # 同事实判定表：template_id → 路径判定（端点级）。逐 id 收口，防按 id 子串乱背书；
    # Confluence 两个 type / Solr 版本信息 type 全库无同事实模板 ⇒ 如实缺席（不背书）。
    _SAME_FACT_BY_TEMPLATE = {
        'nacos-auth-bypass': lambda p: p in ('/nacos/v1/auth/users', '/v1/auth/users'),
        'nacos-authentication-bypass': lambda p: p in ('/nacos/v1/auth/users', '/v1/auth/users'),
        'nacos-info-leak': lambda p: '/v1/cs/configs' in p,
        'solr-admin-query': lambda p: p.startswith('/solr/admin') or p == '/admin',
        'solr-panel-exposure': lambda p: p.startswith('/solr'),
        'prometheus-metrics': lambda p: p in ('/metrics', '/api/metrics'),
        'prometheus-log': lambda p: p in ('/prometheus', '/actuator/prometheus'),
    }

    @staticmethod
    def _norm_path(url: str) -> str:
        """取 url 的 path（去尾斜杠），用于端点级同事实比对。"""
        try:
            from urllib.parse import urlsplit
            return (urlsplit(str(url or '').strip()).path or '').rstrip('/')
        except Exception:
            return ''

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing(self, findings: List[Dict], target: str = '') -> List[Dict]:
        """给引擎行补 nuclei 模板出处（模式C：只背书、不替代、不新增条目）。

        2026-11-23 接线 7 个同事实模板（nacos-auth-bypass / nacos-authentication-bypass /
        nacos-info-leak / solr-admin-query / solr-panel-exposure / prometheus-metrics /
        prometheus-log）：
        · require_slices 只写暴露面板线实际请求过的三切片（phases_recon._panel_slices），
          绝不混入 CVE 线的 severity:critical,high（AND 子集判定，缺席即整引擎退自研）；
        · 同事实判定 = 同 origin + 端点级路径**相等**（命中路径 == 引擎行路径）
          + _SAME_FACT_BY_TEMPLATE 逐 id 语义收口；
        · 模板档位不覆盖引擎档位，只补 judged_by/template_id/tool_severity/证据后缀；
        · 零网络请求；异常 ⇒ log_debug 后原样返回。
        """
        if not findings:
            return findings
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                target,
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'暴露指纹工具背书查询失败: {e}')
            return findings
        if not _hits:
            return findings
        for _f in findings:
            if not isinstance(_f, dict) or not _f:
                continue
            _fpath = self._norm_path(str(_f.get('url') or ''))
            _forigin = self._tool_origin(str(_f.get('url') or ''))
            if not _fpath or not _forigin:
                continue
            for _h in _hits:
                _tid = str(_h.get('template_id') or '').strip()
                _checker = self._SAME_FACT_BY_TEMPLATE.get(_tid)
                if not _checker:
                    continue
                _h_url = str(_h.get('url') or '') or str(_h.get('parameter') or '')
                if self._tool_origin(_h_url) != _forigin:
                    continue
                _hpath = self._norm_path(str(_h.get('parameter') or '') or _h_url)
                # 端点级相等门：命中路径必须与引擎行路径一致（否则是同主机不同端点的事实）
                if not _hpath or _hpath != _fpath:
                    continue
                if not _checker(_hpath):
                    continue
                _f['judged_by'] = 'tool:nuclei'
                _f['template_id'] = _tid
                _f['tool_severity'] = _h.get('severity')
                _f['tool_endorsement_scope'] = 'same-endpoint'
                _f['evidence'] = str(_f.get('evidence') or '') + (
                f"；工具模板 {_tid} 独立命中同一事实（模板档位 {_h.get('severity')}，"
                    '同一主机同路径族）'
                )
                break
        return findings

    # —— net 多协议面线（phases_recon._net_slices）的工具结论消费者（2026-11-24 接线）——
    # 此前 net 线只 record_hits 入索引、无任何 require_slices 使用者（写后不读）。
    # 本消费者与面板线消费模式同构（三态）：None=net 线没跑过（不产出，覆盖缺席如实）；
    # []=跑过且该面干净（工具说干净，不自研二猜）；[..]=net 模板结论原样进报告
    # （judged_by=tool:nuclei + template_id，零自研复核）。require_slices 与
    # phases_recon._net_slices 逐字一致（守卫 tests/test_net_line.py 钉死漂移）。
    _NET_REQUIRED_SLICES = ("network/detection", "network/exposures", "network/misconfig",
                            "network/default-login", "network/enumeration")

    def _net_tool_findings(self, target: str = '') -> List[Dict]:
        """三态消费 net 线工具结论：None/[] → 不产出；[..] → tool_finding 原样交出。"""
        if not str(target or '').strip():
            return []
        try:
            from vulnclaw.core.tool_judges import exposure_findings
            _rows = exposure_findings(
                target,
                require_slices=self._NET_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'net 多协议面工具结论查询失败: {e}')
            return []
        return [r for r in (_rows or []) if isinstance(r, dict)]

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        net_rows = self._net_tool_findings(target=str(target or ''))
        rules = load_exposure_rules(self._rules_path)
        if not rules:
            return net_rows
        base = str(target or "").split("?")[0].rstrip("/")
        if not base:
            return net_rows
        findings: List[Dict] = []
        for rule in rules:
            try:
                findings.extend(await self._scan_rule(base, rule, session))
            except Exception as exc:  # noqa: BLE001 - Single rule exception does not affect other rules
                logger.debug(
                    f"[ExposureFingerprint] 规则 {rule.get('id')} 异常（跳过）: {exc}"
                )
        findings.extend(net_rows)
        return self._apply_tool_backing(findings, target=str(target or ""))

    async def _scan_rule(self, base: str, rule: Dict, session) -> List[Dict]:
        """单条规则：指纹 →（可选指纹本身即漏洞面）→ probes →（可选降级提示）。"""
        fp = rule.get("fingerprint") or {}
        fp_path = str(fp.get("path") or "")
        if not fp_path:
            return []
        fp_resp = await self._probe(base + fp_path, session)
        fp_re = fp.get("_re")
        if fp_re is None and fp.get("pattern"):
            fp_re = re.compile(fp["pattern"], re.I)
        want_status = int(fp.get("status", 200))
        if not fp_resp or fp_resp[0] != want_status or not (fp_re and fp_re.search(fp_resp[1] or "")):
            return []

        self.log_info(
            f"[ExposureFingerprint] {rule.get('name') or rule.get('id')} 指纹命中 → 探测未授权面"
        )
        out: List[Dict] = []

        if isinstance(rule.get("fingerprint_finding"), dict):
            out.append(self._build(base + fp_path, rule["fingerprint_finding"], fp_resp[1]))

        hit = False
        for pr in rule.get("probes") or []:
            if not isinstance(pr, dict):
                continue
            p_path = str(pr.get("path") or "")
            if not p_path:
                continue
            resp = await self._probe(base + p_path, session)
            p_re = pr.get("_re")
            if p_re is None and pr.get("pattern"):
                p_re = re.compile(pr["pattern"], re.I)
            if resp and resp[0] == 200 and p_re and p_re.search(resp[1] or ""):
                out.append(self._build(base + p_path, pr, resp[1]))
                hit = True
                if rule.get("stop_on_first_hit", True):
                    break

        if not hit and isinstance(rule.get("fallback_finding"), dict):
            out.append(self._build(base + fp_path, rule["fallback_finding"], fp_resp[1]))

        return out

    async def _probe(self, url: str, session) -> Optional[Tuple[int, str, Dict]]:
        try:
            return await async_get(url, session=session, timeout=settings.timeout, no_retry=True)
        except Exception as exc:  # noqa: BLE001
            self.log_debug(f"[ExposureFingerprint] 探测异常 {url}: {exc}")
            return None

    @staticmethod
    def _build(url: str, spec: Dict, evidence_snip: str) -> Dict:
        """构造 finding，字段与原三引擎的 _finding 保持一致（type 取 title）。"""
        severity = str(spec.get("severity") or "Medium")
        title = str(spec.get("title") or "")
        desc = str(spec.get("description") or "")
        rec = str(spec.get("recommendation") or "")
        try:
            desc = desc.format(url=url)
        except Exception:  # noqa: BLE001 - Placeholder exception does not block finding
            pass
        return {
            "url": url,
            "parameter": "",
            "method": "GET",
            "type": title,
            "title": title,
            "description": desc,
            "severity": severity,
            "cvss": str(spec.get("cvss") or ""),
            "confidence": "high",
            "engine_confidence": "高" if severity in ("Critical", "High") else "中",
            "evidence": (
                f"请求 {url} 返回 200，产品 JSON 特征命中"
                f"（{str(evidence_snip)[:120]}...）"
            ),
            "payload": url,
            "remediation": rec,
            "recommendation": rec,
        }

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


__all__ = ["ExposureFingerprintEngine", "load_exposure_rules"]
