# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""代码审计 runner（R2 拆分自 scan_main.py）。

run_code_audit 函数体内部自带延迟 import（time/Path/PROJECT_CACHE_DIR/
generate_html_report/traceback），模块头仅保留函数体全局引用。
"""

import datetime
import json
import os
import sys

async def run_code_audit(args):



    """Sprint 2: 代码安全审计工作流（Semgrep + CodeQL + 依赖扫描 + AI 审计 + 报告）"""



    import time



    from pathlib import Path



    from vulnclaw.config import PROJECT_CACHE_DIR



    from vulnclaw.core.report_generator import generate_html_report







    start_time = time.time()



    report_dir = Path(PROJECT_CACHE_DIR) / "reports"



    report_dir.mkdir(parents=True, exist_ok=True)



    deep_dev_dir = Path(PROJECT_CACHE_DIR) / "deep_dev"



    deep_dev_dir.mkdir(parents=True, exist_ok=True)



    patches_dir = report_dir / "patches"



    patches_dir.mkdir(parents=True, exist_ok=True)







    code_arg = getattr(args, 'code', False)



    repo_url = getattr(args, 'repo', None) or (code_arg if isinstance(code_arg, str) else None) or "https://github.com/Anon-Artist/vulnpy.git"



    lang = getattr(args, 'lang', 'python')



    # 兼容 Windows 绝对路径（如 c:\path\to\repo）与 Git URL



    target_name = repo_url.rstrip('/').rstrip('\\').split('/')[-1].split('\\')[-1].replace('.git', '')



    if not target_name or target_name in ('.', '..'):



        target_name = 'repo'







    print("=" * 70)



    print("🔍 Sprint 2 代码安全审计启动")



    print("=" * 70)



    print(f"目标仓库: {repo_url}")



    print(f"语言: {lang}")



    print("")







    findings = []



    codeql_findings = []



    slither_findings = []



    dep_findings = []



    diffs = []



    filtered = []



    errors = []



    repo_path = None



    semgrep_findings_count = 0







    # Step 1: 克隆仓库



    try:



        from vulnclaw.code.repo_manager import get_repo_manager



        mgr = get_repo_manager()



        repo_path = await mgr.clone_repo(repo_url)



        print(f"仓库克隆完成: {repo_path}")



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        errors.append(f"仓库克隆失败: {e}")



        print(f"仓库克隆失败: {e}")



        import traceback



        traceback.print_exc()







    # Step 2: Semgrep 扫描



    if repo_path:



        # 2026-10-06 P0 闭环（第三重）：**能力被配置关闭时必须进 errors**。
        #
        # 事故：`SemgrepAdapter.scan()` 在 `ENABLE_SAST=0` 时
        # **正常返回 [] 而不抛异常** ⇒ 下面那个 `except Exception` 根本不触发
        # => errors 里没有 Semgrep 条目
        # => 摘要上只显示「Semgrep 发现: 0」，读起来像"扫过了、没发现问题"，
        #    实际是**根本没扫**
        # => MCP code.audit 的 partial 判定也拿不到依据
        #    （对照：CodeQL 未安装时是显式 errors.append，所以它能报出来）
        from vulnclaw.config.settings import settings as _sast_settings
        if not _sast_settings.enable_sast:
            _msg = "Semgrep 未执行（ENABLE_SAST=0，代码审计能力已关闭）"
            errors.append(_msg)
            print(f"⚠️ {_msg}")
        else:
            try:



                from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter



                adapter = SemgrepAdapter(config="auto", timeout=300)



                rulesets = ['p/python', 'p/flask', 'p/secrets', 'p/command-injection']



                for ruleset in rulesets:



                    print(f"🔍 Semgrep 扫描规则 {ruleset} ...")



                    batch = await adapter.scan(repo_path, rules=ruleset)



                    findings.extend(batch)



                semgrep_findings_count = len(findings)



                print(f"Semgrep 扫描完成: {len(findings)} 个发")




            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                errors.append(f"Semgrep 扫描失败: {e}")



                print(f"Semgrep 扫描失败: {e}")



                import traceback



            except Exception as e:  # noqa: BLE001 - T15: 单点异常不得中断主流程
                errors.append(f"Semgrep 扫描失败: {e}")
                print(f"Semgrep 扫描失败: {e}")







    # Step 2.5: CodeQL 扫描（二进制缺失时警告并跳过，结果与 Semgrep 合并后统一AI 审计



    if repo_path:



        try:



            from vulnclaw.core.utils import get_tool_path



            codeql_bin = get_tool_path("codeql")



            if codeql_bin is None:



                print("⚠️ CodeQL 未安装（未找codeql 二进制），跳CodeQL 扫描")



                errors.append("CodeQL 未安装（未找codeql 二进制），已跳过")



            else:



                from vulnclaw.code.engines.codeql_adapter import CodeQLAdapter



                codeql = CodeQLAdapter(language=lang)



                codeql_results = await codeql.scan(repo_path)



                findings.extend(codeql_results)



                codeql_findings = codeql_results



                print(f"CodeQL 扫描完成: {len(codeql_results)} 个发现（累计 {len(findings)} 个）")



        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            errors.append(f"CodeQL 扫描跳过: {e}")



            print(f"⚠️ CodeQL 扫描跳过: {e}")



    # Step 2.6: Trivy 配置 / IaC 扫描（第四个「声明了但没接上线」的能力）



    # ⚠️ 同型铁律（照 Semgrep Step 2 的 P0 闭环）：**「没扫」必须进 errors**。
    # 否则摘要上只显示「Trivy 发现: 0」，读起来像"扫过了、没发现问题"，
    # 实际是**根本没扫**——这正是 tests/test_sast_clone_workspace_scan.py
    # 记录的那类事故（"返回空"必须与"扫过但没发现"可区分）。



    if repo_path:



        try:



            from vulnclaw.core.utils import get_tool_path



            from vulnclaw.config.settings import settings as _trivy_settings



            trivy_bin = get_tool_path("trivy")



            if trivy_bin is None:



                _trivy_msg = "Trivy 未安装（未找到 trivy 二进制），已跳过配置/IaC 扫描"



                errors.append(_trivy_msg)



                print(f"⚠️ {_trivy_msg}")



            elif not _trivy_settings.enable_sast:



                _trivy_msg = "Trivy 未执行（ENABLE_SAST=0，配置审计能力已关闭）"



                errors.append(_trivy_msg)



                print(f"⚠️ {_trivy_msg}")



            else:



                from vulnclaw.code.engines.trivy_adapter import TrivyAdapter



                trivy = TrivyAdapter(timeout=300)



                trivy_results = await trivy.scan(repo_path)



                findings.extend(trivy_results)



                print(f"Trivy 配置扫描完成: {len(trivy_results)} 个发现（累计 {len(findings)} 个）")



        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            errors.append(f"Trivy 配置扫描失败: {e}")



            print(f"⚠️ Trivy 配置扫描失败: {e}")



            import traceback



            traceback.print_exc()



            import traceback



            traceback.print_exc()







    # Step 2.7: Slither Solidity 静态分析（仅使用本地已有 solc，绝不自动下载）



    if repo_path:



        try:



            from vulnclaw.core.utils import get_tool_path



            from vulnclaw.config.settings import settings as _slither_settings



            slither_entry = get_tool_path("slither")



            if slither_entry is None:



                _slither_msg = (
                    "Slither 未安装（项目 venv 中未找到 slither 入口），"
                    "已跳过 Solidity 静态分析"
                )



                errors.append(_slither_msg)



                print(f"⚠️ {_slither_msg}")



            elif not _slither_settings.enable_sast:



                _slither_msg = "Slither 未执行（ENABLE_SAST=0，Solidity 审计能力已关闭）"



                errors.append(_slither_msg)



                print(f"⚠️ {_slither_msg}")



            else:



                from vulnclaw.code.engines.slither_adapter import SlitherAdapter



                slither = SlitherAdapter(timeout=300)



                slither_results = await slither.scan(repo_path)



                findings.extend(slither_results)



                slither_findings = slither_results



                print(
                    f"Slither 扫描完成: {len(slither_results)} 个发现"
                    f"（累计 {len(findings)} 个）"
                )



        except Exception as e:  # noqa: BLE001 - 单点异常不得中断主流程；SKIPPED 原因必须进 errors



            errors.append(f"Slither 扫描跳过/失败: {e}")



            print(f"⚠️ Slither 扫描跳过/失败: {e}")





    # Step 3: 依赖扫描



    dep_findings = []



    if repo_path:



        try:



            from vulnclaw.code.dependency_scanner import DependencyScanner



            ds = DependencyScanner(timeout=120)



            dep_findings = await ds.audit_dependencies(repo_path)



            print(f"依赖扫描完成: {len(dep_findings)} CVE")



        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            errors.append(f"依赖扫描失败: {e}")



            print(f"依赖扫描失败: {e}")



            import traceback



            traceback.print_exc()







    # Step 4: AI 审计



    if findings:



        try:



            from vulnclaw.code.ai_auditor import AIAuditor



            auditor = AIAuditor(batch_size=5)



            source_map = {}



            if repo_path:



                for root, _, files in os.walk(repo_path):



                    for fname in files:



                        if fname.endswith('.py'):



                            fpath = os.path.join(root, fname)



                            try:



                                with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:



                                    source_map[os.path.relpath(fpath, repo_path)] = f.read()



                            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                                pass



            filtered, diffs = await auditor.audit_findings(findings, source_code_map=source_map)



            print(f"AI 审计完成: 有效={len(filtered)} 误报={len(findings)-len(filtered)} 修复建议={len(diffs)}")



        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            errors.append(f"AI 审计失败: {e}")



            print(f"AI 审计失败: {e}")



            import traceback



            traceback.print_exc()



            filtered = findings



            diffs = []







    # Step 5: 保存 patch



    patch_files = []



    for i, d in enumerate(diffs[:20], 1):



        patch_name = f"{i:03d}_{d.get('rule_id', 'fix').replace('.', '_')}.patch"



        patch_path = patches_dir / patch_name



        try:



            original = d.get('original', '')



            suggested = d.get('suggested_fix', '')



            file_path = d.get('file', '')



            diff_content = f"--- a/{file_path}\n+++ b/{file_path}\n@@ -1 +1 @@\n-{original}\n+{suggested}\n"



            with open(patch_path, 'w', encoding='utf-8') as f:



                f.write(diff_content)



            patch_files.append(str(patch_path))



        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            errors.append(f"Patch 保存失败: {e}")







    # Step 6: 生成报告



    elapsed = round(time.time() - start_time, 2)



    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')



    report_data = {



        "target": repo_url,



        "repo_path": repo_path,



        "scan_time": datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),



        "elapsed_seconds": elapsed,



        "language": lang,



        "semgrep_findings_count": semgrep_findings_count,



        "codeql_findings_count": len(codeql_findings),



        "slither_findings_count": len(slither_findings),



        "dependency_findings_count": len(dep_findings),



        "ai_filtered_count": len(filtered),



        "ai_diffs_count": len(diffs),



        "patch_files": patch_files,



        "errors": errors,



        "vulnerabilities": filtered + dep_findings,



        "summary": {



            "critical": len([v for v in filtered if v.get('severity') == 'ERROR']),



            "high": len([v for v in filtered if v.get('severity') == 'WARNING']),



            "medium": len([v for v in filtered if v.get('severity') == 'INFO']),



            "low": 0,



            "info": 0,



        }



    }







    # 2026-09-18：文件名必须唯一。原实现只到秒级 ⇒ 同一仓库在同一秒内并发审计 /
    # 重跑会算出同一路径，后一次静默覆盖前一次报告（数据丢失）。
    # 后缀 = PID + 微秒取模，跨进程与同进程重复调用均不重名。
    _uniq = f"{os.getpid()}{time.time_ns() % 1000000:06d}"
    json_path = report_dir / f"code_audit_{target_name}_{timestamp}_{_uniq}.json"



    with open(json_path, 'w', encoding='utf-8') as f:



        json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)



    print(f"📄 JSON 报告: {json_path}")







    try:



        html_path = json_path.with_suffix('.html')



        generate_html_report(report_data, str(html_path))



        print(f"📄 HTML 报告: {html_path}")



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"⚠️ HTML 报告生成失败: {e}")







    # Step 7: 执行报告



    exec_report_path = deep_dev_dir / "code_audit_execution_report.md"



    with open(exec_report_path, 'w', encoding='utf-8') as f:



        f.write("# 代码审计实战验证执行报告\n\n")



        f.write(f"- **扫描目标**: {repo_url}\n")



        f.write(f"- **扫描时间**: {report_data['scan_time']}\n")



        f.write(f"- **耗时**: {elapsed} 秒\n")



        f.write(f"- **Semgrep 发现*: {semgrep_findings_count}\n")



        f.write(f"- **CodeQL 发现*: {len(codeql_findings)}\n")



        f.write(f"- **依赖 CVE *: {len(dep_findings)}\n")



        f.write(f"- **AI 过滤后有效漏*: {len(filtered)}\n")



        f.write(f"- **生成修复 diff *: {len(diffs)}\n")



        f.write(f"- **Patch 文件**: {len(patch_files)} 个\n")



        f.write(f"- **错误**: {len(errors)} 个\n")



        if errors:



            f.write("\n## 错误明细\n")



            for err in errors:



                f.write(f"- {err}\n")



        f.write("\n## 验收结论\n")



        if len(filtered) >= 3 and len(diffs) >= 3:



            f.write("**通过**: 有效漏洞  且修diff \n")



        else:



            f.write("**未通过**: 有效漏洞或修diff 不足\n")



    print(f"📄 执行报告: {exec_report_path}")







    # 保存完整日志



    full_log_path = deep_dev_dir / "code_audit_full_log.txt"



    with open(full_log_path, 'w', encoding='utf-8') as f:



        f.write(f"代码审计完整日志\n目标: {repo_url}\n耗时: {elapsed}s\n")



        f.write(f"Semgrep: {semgrep_findings_count}\nCodeQL: {len(codeql_findings)}\n")



        f.write(f"CVE: {len(dep_findings)}\n有效: {len(filtered)}\nDiff: {len(diffs)}\n")







    print("\n" + "=" * 70)



    print("📊 代码审计结果")



    print("=" * 70)



    print(f"   ⏱️ 耗时: {elapsed} ")




    print(f"   🔍 Semgrep 发现: {semgrep_findings_count} ")




    print(f"   🔬 CodeQL 发现: {len(codeql_findings)} ")




    print(f"   📦 依赖 CVE: {len(dep_findings)} ")




    print(f"   🤖 AI 有效漏洞: {len(filtered)} ")




    print(f"   🔧 修复 diff: {len(diffs)} ")




    print(f"   📝 Patch 文件: {len(patch_files)} ")




    if errors:



        print(f"   ⚠️ 错误: {len(errors)} ")




    print("=" * 70)



    print("代码审计完成")

    # 结构化摘要落盘：供 MCP / 外部程序读取（CLI 仍返回 exit code，不受影响）
    try:
        summary_path = report_dir / "code_audit_summary.json"
        with open(summary_path, "w", encoding="utf-8") as _sf:
            json.dump({
                "repo": repo_url,
                "lang": lang,
                "elapsed_seconds": elapsed,
                "semgrep": semgrep_findings_count,
                "codeql": len(codeql_findings),
                "dependency_cve": len(dep_findings),
                "ai_validated": len(filtered),
                "fix_diffs": len(diffs),
                "patch_files": [str(p) for p in patch_files] if patch_files else [],
                "errors": errors,
            }, _sf, ensure_ascii=False, indent=2, default=str)
        print(f"   📄 摘要文件: {summary_path}")
    except Exception as _e:  # noqa: BLE001
        print(f"   ⚠️ 摘要写入失败: {_e}")



    print("=" * 70)







    if repo_path:



        try:



            from vulnclaw.code.repo_manager import get_repo_manager



            get_repo_manager().cleanup()



        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            pass







    # 2026-10-04：退出码。此前**恒定 return 0**，即使 `errors` 非空（克隆失败 /
    # Semgrep 崩/ CodeQL 缺失 / AI 审计异常）也报成功 ⇒ CI 与自动化**无法检出失败**。
    #
    # 为什么不直接改成 `return 1 if errors else 0`：
    #   `tests/test_scan_main.py::test_semgrep_missing_degrade` 把
    #   「semgrep 缺失 + errors 非空 => 退出码 0」当作**正常降级路径**断言。
    #   改默认值等于单方面变更 CLI 契约 ⇒ 必须先有"致命 vs 可降级"的口径定义（产品决策）。
    #
    # 因此采取**渐进式**：默认行为**分毫未变**（仍 return 0，不撞任何现有测试），
    # 仅在显式开启严格模式时按 `errors` 返回非零，让 CI 能自己选择口径：
    #     python -m vulnclaw.runners.code_audit_runner <repo> --strict-exit
    #     CODE_AUDIT_STRICT_EXIT=1 python -m vulnclaw.runners.code_audit_runner <repo>
    # 注意 `errors` 本身早已在**三处可见**（报告 dict `errors` 字段、markdown「错误明细」
    # 章节、控制台 `⚠️ 错误: N`），所以不存在"失败不可见"的问题，缺的只是退出码语义。
    if _strict_exit_requested() and errors:
        print(f"❌ 严格模式：{len(errors)} 个错误，退出码 1", file=sys.stderr)
        return 1
    return 0


def _strict_exit_requested() -> bool:
    """是否要求"有错误即非零退出"（默认关闭，保持历史契约不变）。"""
    if os.environ.get("CODE_AUDIT_STRICT_EXIT", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    # 命令行开关：宽松匹配，避免 `in` 误伤 argv 里恰好含 "strict" 的仓库名
    return any(str(a).lstrip("-").lower() in ("strict-exit", "strict_exit")
               for a in sys.argv[1:])
