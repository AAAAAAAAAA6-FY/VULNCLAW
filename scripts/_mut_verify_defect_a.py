# -*- coding: utf-8 -*-
"""缺陷 A 变异验证：确认 test_defect_a_mark_done_timing.py 真能拦住回退。

纪律：SURVIVED 一律拒收并追根因；锚点命中数必须 == 1；
每条变异后立刻复跑基线确认还原干净。
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXEC = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
GUARD = "tests/test_defect_a_mark_done_timing.py"

# ---- 变异锚点：**由源码行切片自动生成**（scripts 内的 gen 脚本产出）----
#⚠️ 2026-10-09：此前手抄锚点时踩了「heredoc 吞 \\n」的坑（写进文件变成 //n/），
#    导致锚点命中 0 而我误以为变异器有问题。现改为从真实源码切片生成。
A1_AFTER = '        # 引擎**成功返回**后才记完成（失败会走下面的 except，不写 checkpoint ⇒ 下轮可重试）\n        if _cp is not None:\n            try:\n                _cp.mark_task_done(engine_name, target, "")\n            except Exception:  # noqa: BLE001 - 标记失败绝不能影响扫描\n                audit_suppressed()\n'


A2_AFTER = '        # 引擎**成功返回**后才记完成（超时/异常走下面 except，不写 checkpoint ⇒ 下轮可重试）\n        if _cp2 is not None:\n            try:\n                _cp2.mark_task_done(engine_name, target, param)\n            except Exception:  # noqa: BLE001 - 标记失败绝不能影响扫描\n                audit_suppressed()\n'


MUTATIONS = [
    {"id": "M1", "name": "调用点 1：mark_task_done 移回 await 之前（复原缺陷）",
     "kind": "swap"},
    {"id": "M2", "name": "删掉「仅成功才记」的条件（任何路径都记）",
     "kind": "drop_guard"},
    # [WARN] 2026-10-09 修正（DSH 验收抓出）：原写"只改调用点 1、调用点 2 保持错误位置"
    #   —— 描述与实现都不对（实现与 M1 逐字节相同）。
    #   现 M1 动调用点 1、M3 动**调用点 2**，两者合起来才证明"两处对称都被覆盖"。
    {"id": "M3", "name": "只把调用点 2 移回 await 之前（另一半·另一个函数必须红）",
     "kind": "half"},
    {"id": "M4", "name": "让引擎异常被 except: pass 吞掉（模拟静默空转）",
     "kind": "swallow"},
]


def _run() -> tuple[int, str]:
    # ⚠️ 2026-10-09 修（DSH 在默认环境下实测崩）：
    #   `text=True` 在 Windows 上默认用 GBK 解码，pytest 输出里的非 GBK 字符
    #   （本项目测试输出含中文/符号）会抛 UnicodeDecodeError。
    #   ⇒ 显式 `encoding="utf-8", errors="replace"`，并给子进程也设 PYTHONIOENCODING。
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, "-m", "pytest", GUARD, "-q", "--no-header",
                        "-p", "no:cacheprovider"], cwd=str(ROOT),
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _count(src: str, sub: str) -> int:
    return src.count(sub)


def _mutate_m1(src: str) -> str | None:
    """调用点 1：把 mark_task_done 整块移回 `await` 之前（复原缺陷）。

    实现：删除 await 之后的标记块，并在 `try:` 之前插入同一块。
    ⚠️ 必须"移动整块"而不是只改一行 —— 只改一行会留下孤儿 except（语法坏掉）。
    ⚠️ 本函数所有 `\n` 都是**两字符转义**，由 Write 工具直写。
       （heredoc 会把 `\n` 吞成 `/n`，本项目已踩两次）
    """
    if _count(src, A1_AFTER) != 1:
        return None
    stripped = src.replace(A1_AFTER, "", 1)
    anchor = ('        _cp = getattr(self, "_checkpoint", None)\n'
              '    try:\n')
    if _count(stripped, anchor) != 1:
        return None
    moved = ('        _cp = getattr(self, "_checkpoint", None)\n'
             '        if _cp is not None:\n'
             '            try:\n'
             '                _cp.mark_task_done(engine_name, target, "")\n'
             '            except Exception:  # noqa: BLE001 - 标记失败绝不能影响扫描\n'
             '                audit_suppressed()\n'
             '    try:\n')
    return stripped.replace(anchor, moved, 1)


def _mutate_m2(src: str) -> str | None:
    """删掉「仅成功才记」的条件：把 `if _cp is not None` 改成恒真。"""
    old = ('        if _cp is not None:\n'
           '            try:\n'
           '                _cp.mark_task_done(engine_name, target, "")\n')
    new = ('        if True:\n'
           '            try:\n'
           '                _cp.mark_task_done(engine_name, target, "")\n')
    if _count(src, old) != 1:
        return None
    return src.replace(old, new, 1)


def _mutate_m3(src: str) -> str | None:
    """**只把调用点 2 移回去**（调用点 1 保持正确的 await 之后位置）⇒ 半个守卫。

    ⚠️ 2026-10-09 修正（DSH 验收抓出）：原实现与 `_mutate_m1` **逐字节相同**
       （只有 docstring 不同）⇒ 所谓"M3 覆盖第二处对称修改"是**假的**，
       交付的证据不成立。现改为真正动 `A2_AFTER`（调用点 2）。
       预期：守卫里 `test_mark_done_comes_after_engine_await[_execute_engine_check]`
       必须红 —— 它若不红，说明守卫只覆盖了调用点 1。
    """
    if _count(src, A2_AFTER) != 1:
        return None
    stripped = src.replace(A2_AFTER, "", 1)
    anchor = ('            _cp2 = getattr(self, "_checkpoint", None)\n'
              '        else:\n')
    if _count(stripped, anchor) != 1:
        return None
    moved = ('            _cp2 = getattr(self, "_checkpoint", None)\n'
             '            if _cp2 is not None:\n'
             '                try:\n'
             '                    _cp2.mark_task_done(engine_name, target, param)\n'
             '                except Exception:  # noqa: BLE001 - 标记失败绝不能影响扫描\n'
             '                    audit_suppressed()\n'
             '        else:\n')
    return stripped.replace(anchor, moved, 1)


def _is_syntactically_valid(src: str) -> bool:
    """变异体**语法是否仍合法** —— 语法坏掉的变异**不算有效证据**。

    ⚠️ 2026-10-09 自查发现：第一版 M3 把源码改坏（留下孤儿 `except`），
    守卫因"解析失败"而全红 ⇒ 被误读成"M3 证据充分"。
    **KILLED 必须来自「语义判定失败」，不是「解析失败」。**
    这条自检就是为了强制区分二者。
    """
    import ast
    try:
        ast.parse(src)
        return True
    except SyntaxError as se:
        print(f"      [语法错误] {se.msg} @ line {se.lineno}")
        return False


def _mutate_m4(src: str) -> str | None:
    """把 except 分支里的 warning 换成 pass（静默空转）。"""
    old = '        logger.warning(f"全局扫描 {engine_name} 失败: {e}")\n'
    new = "        pass  # 变异体：静默吞掉\n"
    if _count(src, old) != 1:
        return None
    return src.replace(old, new, 1)


_KINDS = {"M1": _mutate_m1, "M2": _mutate_m2, "M3": _mutate_m3, "M4": _mutate_m4}


def main() -> int:
    if "--list" in sys.argv:
        for m in MUTATIONS:
            print(f"  {m['id']}  {m['name']}")
        return 0

    code, out = _run()
    if code != 0:
        print("[FAIL] 基线不绿，无法归因：")
        print(out[-2000:])
        return 2
    print("[OK] 基线全绿\n")

    original = EXEC.read_text(encoding="utf-8")
    backup = ROOT / "_runtime_cache" / "verify" / "executor_A.bak"
    backup.parent.mkdir(parents=True, exist_ok=True)
    backup.write_text(original, encoding="utf-8")

    results = []
    try:
        for m in MUTATIONS:
            mutated = _KINDS[m["id"]](original)
            if mutated is None:
                print(f"[SKIP] {m['id']} 锚点未唯一命中 ⇒ 锚点失效，**不执行**"
                      f"（不能据此判守卫有洞）")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            if mutated == original:
                print(f"[SKIP] {m['id']} 变异后内容不变 ⇒ 跳过")
                results.append((m["id"], "NO_CHANGE"))
                continue
            # ⚠️ 2026-10-09 新增：语法坏掉的变异**拒绝执行**（不算 KILLED）。
            #   理由：解析失败会让"所有守卫"一起红，那是**无效证据** ——
            #   它没证明任何判定逻辑，只证明变异器手艺差。
            if not _is_syntactically_valid(mutated):
                print(f"[SKIP] {m['id']} 变异体语法非法 ⇒ **变异无效**，"
                      f"不计入 KILLED（须先修变异器）")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            EXEC.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                EXEC.write_text(original, encoding="utf-8")
            status = "KILLED" if rc != 0 else "SURVIVED"
            results.append((m["id"], status))
            # ⚠️ 2026-10-09 修：**打印全部** FAILED 行，原先只取第一个
            #   （`next(...)`）⇒ M3 明明同时让 `_execute_engine_check` 的守卫红了，
            #   却只报了 `_execute_global_scan` ⇒ 看起来像"M3 打错了函数"，
            #   差点被我误判成守卫问题。**变异报告必须完整，否则等于没验。**
            failed_lines = [ln.strip() for ln in out.splitlines()
                            if ln.startswith(("FAILED", "ERROR"))]
            print(f"{'[OK]' if status == 'KILLED' else '[FAIL]'}  {m['id']} {status}  {m['name']}")
            for fl in failed_lines:
                print(f"      - {fl}")
            if not failed_lines and rc != 0:
                print("      (无 FAILED 行但退出码非 0 —— 可能是收集/内部错误，需人工看)")
            rc2, _ = _run()
            if rc2 != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）⇒ 中止")
                return 3
    finally:
        #还原**无条件**执行（异常路径也必须还原，不能留变异体在工作区）
        EXEC.write_text(original, encoding="utf-8")

    # ⚠️ 2026-10-09 修：还原校验**移出 finally**。
    #   原实现在 `finally` 里 `return 4`，而 Python 规定 **`finally` 中的
    #   `return` 会吞掉正在传播的异常**（并触发 SyntaxWarning）
    #   ⇒ 万一主流程抛异常，还原不一致这条会被静默跳过。
    #   现在 finally 只负责写回，校验与退出码在正常路径上做。
    if EXEC.read_text(encoding="utf-8") != backup.read_text(encoding="utf-8"):
        print("[FAIL] 还原结果与备份不一致（工作区可能残留变异体）")
        return 4

    print("\n" + "=" * 68)
    surv = [r for r in results if r[1] != "KILLED"]
    print(f"KILLED    : {len(results) - len(surv)}/{len(MUTATIONS)}")
    print(f"非 KILLED : {[r[0] for r in surv]}")
    if surv:
        print("\n[FAIL] 有变异未被杀死 ⇒ 守卫有盲区，不可提交。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
