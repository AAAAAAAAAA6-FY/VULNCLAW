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










    try:



        from vulnclaw.code.repo_manager import get_repo_manager



        mgr = get_repo_manager()



        repo_path = await mgr.clone_repo(repo_url)



        print(f"仓库克隆完成: {repo_path}")



    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



        errors.append(f"仓库克隆失败: {e}")



        print(f"仓库克隆失败: {e}")



        import traceback



        traceback.print_exc()










    if repo_path:



        # 2026-10-06 P0 Closed-loop (third level): **Must enter errors when the capability is configured off**.
        #
        # Incident: `SemgrepAdapter.scan()` when `ENABLE_SAST=0`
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




            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



                errors.append(f"Semgrep 扫描失败: {e}")



                print(f"Semgrep 扫描失败: {e}")



                import traceback



            except Exception as e:  # noqa: BLE001 - T15: Single-point exceptions must not interrupt the main process
                errors.append(f"Semgrep 扫描失败: {e}")
                print(f"Semgrep 扫描失败: {e}")







    # Step 2.5: CodeQL scan (warn and skip if binary is missing, merge results with Semgrep for unified AI audit)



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



        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



            errors.append(f"CodeQL 扫描跳过: {e}")



            print(f"⚠️ CodeQL 扫描跳过: {e}")






    # ⚠️ Homology iron law (following Semgrep Step 2's P0 closed-loop): **'Not scanned' must enter errors**.
    # Otherwise, only 'Trivy found: 0' is displayed on the summary, which sounds like 'Scanned, no issues found'
    # Record such incidents ("Return empty" must be distinguishable from "Scanned but not found").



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



        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



            errors.append(f"Trivy 配置扫描失败: {e}")



            print(f"⚠️ Trivy 配置扫描失败: {e}")



            import traceback



            traceback.print_exc()



            import traceback



            traceback.print_exc()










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



        except Exception as e:  # noqa: BLE001 - Single-point exceptions must not interrupt the main process; SKIPPED reasons must go into errors



            errors.append(f"Slither 扫描跳过/失败: {e}")



            print(f"⚠️ Slither 扫描跳过/失败: {e}")





        # Step 2.8: Forge dynamic fuzz (P1 prototype) —— 与 Slither 同级 fail-closed
        try:
            forge_entry = get_tool_path("forge")
            if forge_entry is None:
                _forge_msg = (
                    "Forge 未安装（未找到 forge 入口，需 foundryup 安装 Foundry），"
                    "已跳过动态 fuzz 分析"
                )
                errors.append(_forge_msg)
                print(f"⚠️ {_forge_msg}")
            elif not _slither_settings.enable_sast:
                _forge_msg = "Forge fuzz 未执行（ENABLE_SAST=0，Solidity 审计能力已关闭）"
                errors.append(_forge_msg)
                print(f"⚠️ {_forge_msg}")
            else:
                from vulnclaw.code.engines.fuzz_adapter import ForgeFuzzAdapter

                fuzz = ForgeFuzzAdapter(timeout=600)
                fuzz_results = await fuzz.scan(repo_path)
                findings.extend(fuzz_results)
                forge_fuzz_findings = fuzz_results
                print(
                    f"Forge fuzz 扫描完成: {len(fuzz_results)} 个发现"
                    f"（累计 {len(findings)} 个）"
                )
        except Exception as e:  # noqa: BLE001 - SKIPPED 原因进 errors，不中断主流程
            errors.append(f"Forge fuzz 扫描跳过/失败: {e}")
            print(f"⚠️ Forge fuzz 扫描跳过/失败: {e}")

        # Step 2.9: Onchain read-only verification (P2, 2026-12-06；2026-12-14 改为直连 JSON-RPC) —— eth_call 只读，永不签名
        try:
            from vulnclaw.code.engines.onchain_adapter import OnchainVerifyAdapter

            oc = OnchainVerifyAdapter(timeout=120)
            oc_results = await oc.scan(repo_path)
            findings.extend(oc_results)
            print(
                f"Onchain 验证完成: {len(oc_results)} 个只读状态观测"
                f"（累计 {len(findings)} 个）"
            )
        except Exception as e:  # noqa: BLE001 - SKIPPED 原因进 errors，不中断主流程
            errors.append(f"Onchain 验证跳过/失败: {e}")
            print(f"⚠️ Onchain 验证跳过/失败: {e}")

        # Step 2.10: Solidity source lint (P0, 2026-12-06) —— 纯 regex 源码级扫描，零外部依赖，
        # 不依赖 slither/solc 可编译（Arc 实战教训：flatten 依赖树成本高）
        try:
            from vulnclaw.code.engines.solc_source_lint import SolcSourceLintEngine

            sl = SolcSourceLintEngine()
            sollint_results = await sl.scan(repo_path)
            findings.extend(sollint_results)
            print(
                f"Solidity 源码 lint 完成: {len(sollint_results)} 个发现"
                f"（累计 {len(findings)} 个）"
            )
        except Exception as e:  # noqa: BLE001 - SKIPPED 原因进 errors，不中断主流程
            errors.append(f"Solidity 源码 lint 跳过/失败: {e}")
            print(f"⚠️ Solidity 源码 lint 跳过/失败: {e}")

    # Step 3: Dependency scan



    dep_findings = []



    if repo_path:



        try:



            from vulnclaw.code.dependency_scanner import DependencyScanner



            ds = DependencyScanner(timeout=120)



            dep_findings = await ds.audit_dependencies(repo_path)



            print(f"依赖扫描完成: {len(dep_findings)} CVE")



        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



            errors.append(f"依赖扫描失败: {e}")



            print(f"依赖扫描失败: {e}")



            import traceback



            traceback.print_exc()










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



                            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



                                pass



            filtered, diffs = await auditor.audit_findings(findings, source_code_map=source_map)



            print(f"AI 审计完成: 有效={len(filtered)} 误报={len(findings)-len(filtered)} 修复建议={len(diffs)}")



        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



            errors.append(f"AI 审计失败: {e}")



            print(f"AI 审计失败: {e}")



            import traceback



            traceback.print_exc()



            filtered = findings



            diffs = []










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



        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



            errors.append(f"Patch 保存失败: {e}")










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







    # 2026-09-18: File names must be unique. Original implementation only to second level ⇒ Concurrent auditing / within the same second in the same repository
    _uniq = f"{os.getpid()}{time.time_ns() % 1000000:06d}"
    json_path = report_dir / f"code_audit_{target_name}_{timestamp}_{_uniq}.json"



    with open(json_path, 'w', encoding='utf-8') as f:



        json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)



    print(f"📄 JSON 报告: {json_path}")







    try:



        html_path = json_path.with_suffix('.html')



        # Round41b：执行摘要 AI 建议增强（fail-soft）
        try:
            from vulnclaw.core.report_generator import ai_enhance_executive_summary as _ai_es
            await _ai_es(report_data)
        except Exception as _ai_es_e:  # noqa: BLE001 - AI 增强失败不阻断报告渲染
            logger.debug(f"[ExecSummary] AI 建议增强异常（忽略）: {_ai_es_e}")

        generate_html_report(report_data, str(html_path))



        print(f"📄 HTML 报告: {html_path}")



    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



        print(f"⚠️ HTML 报告生成失败: {e}")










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



        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



            pass







    # 2026-10-04: Exit codes. Previously **always return 0**, even if `errors` is not empty (clone failure /
    # Semgrep crash/ CodeQL missing / AI audit exception) reported success ⇒ CI and automation **cannot detect failure**.
    #
    # Changing the default value is a unilateral change to the CLI contract ⇒ There must be a definition of "critical vs degradable" (product decision).
    #
    #     python -m vulnclaw.runners.code_audit_runner <repo> --strict-exit
    #     CODE_AUDIT_STRICT_EXIT=1 python -m vulnclaw.runners.code_audit_runner <repo>
    # Note that `errors` itself is already visible in **three places** (report dict `errors` field, markdown "error details"
    # section, console `⚠️ Error: N`), so there is no "failure invisible" issue; what is missing is just the semantics of the exit code.
    if _strict_exit_requested() and errors:
        print(f"❌ 严格模式：{len(errors)} 个错误，退出码 1", file=sys.stderr)
        return 1
    return 0


def _strict_exit_requested() -> bool:
    """是否要求"有错误即非零退出"（默认关闭，保持历史契约不变）。"""
    if os.environ.get("CODE_AUDIT_STRICT_EXIT", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    return any(str(a).lstrip("-").lower() in ("strict-exit", "strict_exit")
               for a in sys.argv[1:])
