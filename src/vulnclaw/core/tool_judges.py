# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""引擎侧“工具优先”三态适配（2026-11-19）。

引擎只调一个函数就能把判定权交给工具：

    hit = exposure_findings(target, template_substrings=("prometheus",))
    if hit is not None:      # 工具跑过（[] = 干净，非空 = 命中）
        return hit           # 不再用自研判据二次猜
    # 工具没跑过（未安装/超时/不可达）⇒ 走下面的自研兜底

三态语义（与 core/tool_hit_index.lookup 对齐，不要改）：

  · None —— 工具没跑过：调用方必须退回自研判据兜底，并在 coverage 里体现缺失；
  · []   —— 工具跑过且没有命中该切片：调用方闭嘴（工具说干净；自研再猜一遍就是
             重复报 + 误报的源头，历史上 /metrics 被两个引擎重复报就是这么来的）；
  · [..] —— 工具的命中切片，每条带 judged_by=tool:<name> 与 template_id。

实现刻意很短：判定、归一化、AI 表态全部在 tool_triage 与 tool_hit_index，
这里只做「从索引切片 + 转 finding」这一步，避免又长出一套自己的口径。
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

__all__ = ["exposure_findings", "tool_upgrades", "tool_coverage_note"]


def exposure_findings(
    target: Any,
    *,
    tool: str = "nuclei",
    template_substrings: Iterable[str] = (),
    template_any: Iterable[str] = (),
    require_slices: Iterable[str] = (),
    type_prefix: str = "Nuclei",
    source: str = "nuclei",
    limit: int = 0,
) -> Optional[List[Dict[str, Any]]]:
    """从共享索引切出该 origin 上工具命中的暴露面结论（三态，见模块说明）。"""
    from vulnclaw.core.tool_hit_index import lookup
    from vulnclaw.core.tool_triage import tool_finding

    hits = lookup(
        tool, target,
        template_any=template_any,
        template_substrings=template_substrings,
        require_slices=require_slices,
        limit=limit,
    )
    if hits is None:
        return None
    out: List[Dict[str, Any]] = []
    for item in hits:
        finding = tool_finding(item, target, tool=tool, source=source, type_prefix=type_prefix)
        finding["parameter"] = str(item.get("matched") or "")[:200]
        out.append(finding)
    return out


def tool_upgrades(
    target: Any,
    *,
    tool: str = "nuclei",
    template_substrings: Iterable[str] = (),
    template_any: Iterable[str] = (),
    require_slices: Iterable[str] = (),
    type_prefix: str = "Nuclei",
    source: str = "nuclei",
    limit: int = 0,
) -> List[Dict[str, Any]]:
    """**模式 C：只追加/升级，不替代**（docs/ENGINE_TOOL_JUDGE_POLICY.md 4.6.2）。

    与 exposure_findings 的唯一差别在 `[]` 怎么用：

      * exposure_findings 的 [] = 「工具跑过且干净」⇒ 调用方闭嘴（模式 A/B）；
      * tool_upgrades 的 [] = 「没有可追加的东西」⇒ 调用方**照旧跑自己的判据**。

    什么时候必须用模式 C：引擎判的命题比模板**弱或不同类**（指纹、疑似、风险面、前置条件），
    例如 `shiro_rememberme` 判"框架指纹"、`spring4shell` 判"参数绑定异常疑似"，
    而对应 CVE 模板判的是"真的打通了"。此时工具没命中**不能**否定引擎的结论 ——
    指纹到处都是、默认密钥并非到处都有。方向搞反一次就是一类静默漏报。

    注意：本函数**不**返回 None。调用方不需要区分"工具没跑"与"跑了没命中"，
    因为两种情况下调用方的行为完全相同（都保留自研结论）。
    """
    hits = exposure_findings(
        target, tool=tool,
        template_substrings=template_substrings,
        template_any=template_any,
        require_slices=require_slices,
        type_prefix=type_prefix,
        source=source,
        limit=limit,
    )
    return list(hits or [])


class ToolFirstExposureMixin:
    """暴露面引擎的「工具优先」混入：声明模板切片即可，scan() 开头一行接入。

    用法（引擎类继承它，并声明切片）：

        class SwaggerApiDocEngine(BaseEngine, ToolFirstExposureMixin):
            nuclei_template_substrings = ("swagger", "openapi")

            async def scan(self, target, session, **kwargs):
                _tool = self._tool_first(target)
                if _tool is not None:
                    return _tool          # 工具跑过：命中即结论，[] 即清理
                ...                       # 只有工具没跑过才走自研兜底

    为什么要 mixin：同一个三态逻辑手抄进 6 个引擎，迟早有一处抄错（把 None 当 []
    就会让「工具没跑」变成「工具说干净」——静默漏报，最难查）。
    """

    #: 匹配的 nuclei 模板 id 子串（任一命中即算该引擎的切片）
    nuclei_template_substrings: tuple = ()
    #: 精确模板 id 清单（按 id 接工具的唯一正确姿势）。
    #: 2026-11-19 教训：按 id **子串** 匹配会撞上同名不同事的模板（backup 撞到备份产品
    #: 登录页、prometheus 撞到 /graph 面板 UI）⇒ 假阴性。能列 id 就别用子串。
    nuclei_template_ids: tuple = ()
    #: finding 的 type 前缀（沿用各引擎既有命名，避免改动去重键）
    nuclei_type_prefix: str = "Nuclei"
    #: finding 的 source（沿用各引擎既有 source）
    nuclei_source: str = "nuclei"
    #: 日志里的切片名（排障用）
    nuclei_slice_name: str = ""

    #: **必须被工具覆盖到**的模板切片（如 "http/exposed-panels"）。
    #: 空集 = 不要求（任何一次 nuclei 运行都算）——只在「该引擎的判定与模板档位无关」时用；
    #: 有值时若本次运行没请求该切片，索引返回 None ⇒ 引擎退回自研兜底。
    #: 这条是「工具跑过」与「工具覆盖过我这一类」的分界线，写错的代价是静默漏报。
    nuclei_required_slices: tuple = ()

    def _tool_first(self, target: Any):
        """三态取数（见 exposure_findings）：None=工具未跑；[]=跑过无命中；[..]=命中。"""
        from vulnclaw.core.logger import logger

        name = self.nuclei_slice_name or type(self).__name__
        try:
            hit = exposure_findings(
                target,
                template_substrings=self.nuclei_template_substrings,
                template_any=self.nuclei_template_ids,
                require_slices=self.nuclei_required_slices,
                type_prefix=self.nuclei_type_prefix,
                source=self.nuclei_source,
            )
        except Exception as _exc:  # noqa: BLE001 - 工具优先路径故障必须能退回兜底
            logger.debug("[%s] 工具优先路径失败，退回自研兜底: %s", name, _exc)
            return None
        if hit is None:
            logger.info(
                "[%s] 工具未在本 origin 运行，走自研兜底（覆盖缺失需在报告标注）", name)
            return None
        if not hit:
            logger.info(
                "[%s] 工具已跑过且未命中该切片，不再自研二次判定: target=%s", name, target)
        return hit


def tool_coverage_note(
    target: Any,
    *,
    tool: str = "nuclei",
    slice_name: str = "",
) -> Dict[str, Any]:
    """给日志用的一句话覆盖说明：工具跑没跑、这个切片有没有结论。

    引擎在退回兜底时应当把它写进日志，让「工具本该覆盖但没跑」在日志里可见；
    报告侧的覆盖口径由 coverage.json 负责，这里不重复记账。
    """
    from vulnclaw.core.tool_hit_index import tool_ran
    ran = tool_ran(tool, target)
    return {
        "tool": tool,
        "slice": slice_name,
        "ran": ran,
        "note": "工具已运行（结论以工具为准）" if ran else "工具未运行（本轮走自研兜底，覆盖缺失需在报告标注）",
    }
