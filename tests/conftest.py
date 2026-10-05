"""pytest 共享夹具：项目根入 sys.path + 不依赖外网/真实 AI。"""
import os
import sys
# 1. 全局字节码
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("PYTHONPYCACHEPREFIX", "")
# 2. Nuclei/uncover HOME 垃圾重定向
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_RT = os.path.join(PROJECT_ROOT, "_runtime_cache", "tools")
for _sub in ("", "nuclei", "uncover"):
    try:
        os.makedirs(os.path.join(_RT, _sub), exist_ok=True)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        pass
os.environ["HOME"] = _RT
os.environ["USERPROFILE"] = _RT
os.environ["NUCLEI_CONFIG_DIR"] = os.path.join(_RT, "nuclei")
os.environ["UNCOVER_CONFIG_DIR"] = os.path.join(_RT, "uncover")
# 3. Windows 编码
sys.dont_write_bytecode = True
if sys.platform.startswith("win"):
    import io as _io
    for _n in ("stdout", "stderr"):
        _s = getattr(sys, _n)
        try:
            if hasattr(_s, "reconfigure"): _s.reconfigure(encoding="utf-8", errors="replace"); continue  # noqa: E702, E701 - 保持单行紧凑写法
        except Exception: pass  # noqa: BLE001, E701 - T15: 容错路径，单点异常不得中断主流程
        if hasattr(_s, "buffer"):
            try:
                setattr(sys, _n, _io.TextIOWrapper(_s.buffer, encoding="utf-8", errors="replace", line_buffering=True))
            except Exception: pass  # noqa: BLE001, E701 - T15: 容错路径，单点异常不得中断主流程
    os.environ.setdefault("TQDM_DISABLE", "1")

# 4. 屏蔽上次扫描残留的 .env 配置（ALLOWED_SCOPE/PROXY）对测试的影响：
#    本地靶场请求不被 E5 越界守卫拦截、不走代理；.env 文件内容原样保留。
os.environ["ALLOWED_SCOPE"] = ""
os.environ["PROXY"] = ""
# 5. 屏蔽 2026-09-19 生产扫描调参（同类问题：.env 值会改变工具可用性与阶段预算，
#    让"该工具应可用"（如 gospider 注册名解析守卫）或"默认预算=480"这类断言假失败）。
#    这里统一复位到**声明默认值**，保证测试与 .env 解耦（int 型字段不能置空串）。
os.environ["TOOL_DENYLIST"] = ""
os.environ["NUCLEI_BATCH_TARGETS"] = "0"
os.environ["RECON_BUDGET_FLOOR_S"] = "480"
os.environ["NUCLEI_RUN_TIMEOUT"] = "240"
os.environ["NUCLEI_AUTO_UPDATE"] = "1"
# 参数挖掘消费侧总开关：Field 默认 **True**，但 `.env:315` 覆盖为 false ⇒ 测试若沿用 .env
# 就会让"参数挖掘入队"一族用例全红（test_param_mining_taskgen / test_sp15_param_mining_e2e
# 共 9 个，实测 2026-09-30），且 `test_switch_off_no_mining_tasks`（显式设 False 测闸门）
# 会退化成空转。此处复位到**声明默认值**，与上面几条同一口径。
os.environ["SCAN_PARAM_MINING"] = "1"
# Redis：`.env:22` 配了 `REDIS_URL=redis://localhost:6379/0`，但本机通常没有 Redis 服务。
# `MultiTargetContext(redis_url=None, ...)` 的契约是"空 ⇒ 内存模式"（其 ctor 是
# `redis_url or settings.redis_url`），**显式传 None 无法表达"强制内存"** ⇒ 测试里本应
# 走内存模式的用例会去连真 Redis：`test_memory_fallback` 断言 is_redis_mode is False 直接红、
# `test_prefix_isolation` 抛 ConnectionRefusedError（2026-09-30 实测）。
# 置空 = 与"未配置 Redis"等价 ⇒ 两个用例恢复成真正的内存模式语义，且整套测试不再依赖
# 本机是否恰好跑着 Redis。
os.environ["REDIS_URL"] = ""
# 6. 屏蔽 HTTP 归档（2026-09-19 方案 B）：.env 里 HTTP_ARCHIVE=1 是**生产开关**，
#    若测试期生效，全量跑会在 _runtime_cache/http_archive/ 写一堆 jsonl（不影响断言，纯脏文件）。
#    归档用例自身 monkeypatch 这三个开关，不受此处影响。
os.environ["HTTP_ARCHIVE"] = "0"
os.environ["HTTP_ARCHIVE_FULL"] = "0"
os.environ["HTTP_ARCHIVE_RAW_SECRETS"] = "0"
# 7. 屏蔽请求去重（2026-09-30）：`.env` 的 HTTP_DEDUP_ENABLED=true 会让**相同请求在
#    600s 内只发一次**（进程级 `_DEDUP_SEEN`，键含 method/url/body/cookie）。同一文件内
#    多个用例常发同样的请求 ⇒ 第二个用例拿到 `[REQUEST-DEDUPLICATED]`（status=0）而不是
#    桩响应，断言全错（实测 test_scope_guard 的归档组与代理语义组 7 个用例如此红）。
#    去重是**生产端省流量优化**，测"引擎/HTTP 层行为"时必须关掉 —— 否则测的是去重本身。
os.environ["HTTP_DEDUP_ENABLED"] = "0"

import pytest  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
_SRC = os.path.join(PROJECT_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)
del _RT, _sub, _n, _s, _SRC


@pytest.fixture
def anyio_backend():
    return "asyncio"


# 7. 每个用例前重置 core/utils 的**进程级**全局 HTTP 闸门（2026-09-30）。
#    `_TARGET_FAIL`（失败熔断器）与 `_HTTP_REQ_COUNT`（单目标请求预算）都是模块级
#    全局，且键 `_target_host(url)` **仅 hostname、不含端口** ⇒ 测试里多个 127.0.0.1
#    本地 lab **共享同一份状态**。一个用例发 ~150 个 404（如 info_leak 扫
#    SENSITIVE_PATHS）就会：core/utils 把 `status>=400` 一律计"失败" ⇒ 连续 25 次
#    熔断 60s ⇒ 后续所有同主机用例的请求被 `[REQUEST-BREAKER]` 直接短路
#    （实测本地 lab 收到 **0** 个请求），并顺带耗尽请求预算。
#    症状是"单跑过、批量挂"的**顺序污染**（test_engines_core.py 的 40 个存量失败
#    全部由此起，2026-09-30 用"恢复拆分前文件跑基线对照"才定位到）。
#    在此统一重置，任何用本地 lab 的测试文件都不必各自处理。
@pytest.fixture(autouse=True)
def _reset_global_http_gates():
    from vulnclaw.core.utils import reset_http_breaker, reset_http_budget

    reset_http_breaker()
    reset_http_budget()
