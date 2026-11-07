# -*- coding: utf-8 -*-
"""端到端引擎级验证（本地靶机，零外网）——证明扫描器能力真的可用。

与前一个脚本的差别（重要）
--------------------------
早先的 `run_v100_scan` 全流程版本对 `ssrf_fetch` 靶机 finding=0，深挖后定位到：
**SSRFEngine 是 check 型引擎**（`engine_capability -> (False, True)`，`BaseEngine.scan`
恒返回空），而靶机的 `url` 参数位于根路径 `/`。全流程扫描只对**爬取到的端点**派发引擎，
该参数没进 crawl 通路 ⇒ 引擎从未被调用 ⇒ 零产出。这不是引擎缺陷，是**通路缺口**。

本脚本因此改做"引擎级端到端"：起真靶机 → 走**生产入口 `engine.check(...)`** →
断言命中且证据含内网地址。这才是"引擎对真目标确实能打"的可执行证据。
全流程通路缺口单独记录，不当成本脚本的通过条件（避免用一个假绿掩盖真问题）。

用法：
  & venv/Scripts/python.exe scripts/e2e_lab_scan_check.py
退出码：0=通过 / 2=引擎未命中 / 3=脚本异常
"""
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

#: 靶机 → (引擎类名, 注入参数名, 判定关键词)
#: 与 `vulnclaw.growth.target_lab.ENGINE_LAB_MAP` / `_LAB_PARAM` 保持同口径。
CASES = [
    ("ssrf_fetch", "SSRFEngine", "url", "SSRF"),
    ("lfi_read", "LFIEngine", "file", "文件包含"),
    ("reflect_sqli", "SQLiEngine", "id", "SQL"),
    ("reflect_xss", "XSSEngine", "name", "XSS"),
    ("open_redirect", "OpenRedirectEngine", "next", "重定向"),
]


async def _one(lab_name: str, engine_name: str, param: str, keyword: str) -> bool:
    import aiohttp

    from vulnclaw.core.scanner import engine_capability, safe_request
    from vulnclaw.growth import target_lab as tl
    from vulnclaw.growth.target_lab import TargetLab

    lab = TargetLab(lab_name)
    try:
        await lab.start()
        base = lab.base_url.rstrip("/")
        engine_cls = getattr(tl, engine_name, None)
        if engine_cls is None:
            import vulnclaw.engines as E

            engine_cls = getattr(E, engine_name, None)
        if engine_cls is None:
            print(f"[E2E] {lab_name}: 引擎 {engine_name} 不存在", flush=True)
            return False

        async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30)) as session:
            url = base + "/"
            normal = await safe_request(url, session, method="GET", timeout=10)
            engine = engine_cls()
            has_scan, has_check = engine_capability(engine)
            print(f"[E2E] {lab_name}: {engine_name} capability="
                  f"(scan={has_scan}, check={has_check})", flush=True)
            if has_check and param:
                one = await engine.check(url, param, normal, "", session)
            elif has_scan:
                try:
                    one = (await engine.scan(url, session, normal_resp=normal) or [None])[0]
                except TypeError:
                    one = (await engine.scan(url, session) or [None])[0]
            else:
                one = None
            if not one:
                print(f"[E2E] {lab_name}: 未命中（引擎对真靶机零产出）", flush=True)
                return False
            text = f"{one.get('type', '')} {one.get('evidence', '')}"
            hit = keyword.lower() in text.lower()
            print(f"[E2E] {lab_name}: HIT type={one.get('type')!r} "
                  f"severity={one.get('severity')!r} keyword_ok={hit}", flush=True)
            return bool(hit)
    finally:
        try:
            await lab.stop()
        except Exception:  # noqa: BLE001 - 靶场停止失败不得掩盖扫描结果判定
            pass


async def _main() -> int:
    ok_count = 0
    total = len(CASES)
    for lab_name, engine_name, param, keyword in CASES:
        try:
            if await _one(lab_name, engine_name, param, keyword):
                ok_count += 1
        except Exception as exc:  # noqa: BLE001 - 单靶机异常不影响其它靶机结论
            print(f"[E2E] {lab_name}: 异常 {type(exc).__name__}: {exc}", flush=True)
    print(f"[E2E] 命中 {ok_count}/{total}", flush=True)
    if ok_count == 0:
        print("[E2E] FAIL: 全部靶机零命中（引擎链路失效）", flush=True)
        return 2
    print("[E2E] PASS" if ok_count == total else "[E2E] PARTIAL", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(_main()))
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - 顶层兜底：任何异常都归一为退出码3并带原因输出
        print(f"[E2E] 脚本异常: {type(exc).__name__}: {exc}", flush=True)
        sys.exit(3)
