# -*- coding: utf-8 -*-
"""R16an (2026-12-17): DNS 爆破不得拖死进程。

背景（faulthandler 实证）：12-17 natas-13 复跑里，
asyncio.wait_for(_offload(brute_force_subdomains, ...), timeout=settings.recon_dns_brute_wait_s)
已超时 200s 后，仍有 DNS 线程停在 dns/query.py:receive_udp（dnspython 查询无限挂起），
且线程非 daemon ⇒ with ThreadPoolExecutor(...) 的 shutdown(wait=True) 把**进程退出**拖住，
最终整轮扫描 7423s 不退出。

本守卫锁四件事：
  1. DNS 爆破的线程池必须是 **daemon 线程**（挂死不得阻止进程退出）；
  2. 爆破必须有**硬截止**（复用 settings.recon_dns_brute_wait_s，不新配置项）；
  3. 不得再用 with ThreadPoolExecutor(...) 包裹整个爆破（旧实现的退出阻塞源）；
  4. worker 数有下限 4（避免单 worker 串行跑整字典）。
"""
from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_RECON = _ROOT / 'src' / 'vulnclaw' / 'modules' / 'recon.py'


def _brute_force_block() -> str:
    """截取 brute_force_subdomains 函数体（含爆破池逻辑）。"""
    src = _RECON.read_text(encoding="utf-8")
    start = src.index("def brute_force_subdomains(")
    end = src.index("async def get_subdomains_async(", start)
    return src[start:end]


def _code_only(block: str) -> str:
    """去掉注释行（# 开头）—— 注释里提到旧 API 不算「还在用旧 API」。"""
    out = []
    for line in block.splitlines():
        if line.lstrip().startswith("#"):
            continue
        out.append(line)
    return "\n".join(out)


def test_dns_brute_pool_uses_daemon_threads():
    """① DNS 爆破线程必须 daemon → 挂死不阻止进程退出。"""
    block = _brute_force_block()
    assert "daemon=True" in block, "DNS 爆破线程非 daemon：挂死的 dnspython 查询会拖住进程退出"
    assert re.search(r"_t_mod\.Thread\([^)]*daemon=True", block, re.S), (
        "DNS 爆破应用 threading.Thread(..., daemon=True) 而非默认非 daemon 线程")


def test_dns_brute_has_hard_deadline():
    """② 爆破必须有硬截止，且复用 settings.recon_dns_brute_wait_s（不新增配置项）。"""
    block = _brute_force_block()
    assert "settings.recon_dns_brute_wait_s" in block, (
        "DNS 爆破未读 settings.recon_dns_brute_wait_s → 无硬截止上限")
    assert re.search(r"_deadline\s*=\s*time\.time\(\)\s*\+", block), (
        "DNS 爆破缺少基于时钟的硬截止时间")


def test_dns_brute_no_blocking_executor_context():
    """③ 不得用 with ThreadPoolExecutor(...) 包裹整个爆破。

旧实现的 with 退出时 shutdown(wait=True) 会等待**全部** future，
外层 asyncio.wait_for 只能取消 await、杀不掉线程 ⇒ 进程退出被拖住。
"""
    block = _code_only(_brute_force_block())
    assert "with ThreadPoolExecutor(" not in block, (
        "DNS 爆破仍用 with ThreadPoolExecutor(...) 包裹 ⇒ 退出时会被未完成查询阻塞")


def test_dns_brute_worker_count_has_floor():
    """④ worker 数下限 4（旧实现 MAX_THREADS=3 ⇒ 3//2=1 单 worker 串行跑 500 条）。"""
    block = _brute_force_block()
    assert re.search(r"max_workers\s*=\s*max\(4,", block), (
        "DNS 爆破 worker 数应有下限 4（避免单 worker 串行跑整字典）")
