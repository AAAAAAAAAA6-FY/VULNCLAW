"""pytest 共享夹具：项目根入 sys.path + 不依赖外网/真实 AI。"""
import os
import sys
# 1. 全局字节码
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("PYTHONPYCACHEPREFIX", "")
# 2. Nuclei/uncover HOME 垃圾重定向
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 2026-10-24 ledger isolation (R33 lesson, must take effect early):
# task_ledger.py writes a PROCESS-SHARED append-only file by default at
# _runtime_cache/ledger/task_events.jsonl. pytest has 10+ SmartTaskQueue fixtures
# and thousands of add_task calls => one regression run pollutes real scan ledger
# (measured 1757 -> 5871 events, 5 processes mixed, I1 diff +310 -> +3516).
# setdefault: do not override an explicit caller value; env var (not module const)
# so subprocess children inherit the same isolated dir.
os.environ.setdefault(
    "VULNCLAW_LEDGER_DIR",
    os.path.join(PROJECT_ROOT, "_runtime_cache", "tmp", "pytest_ledger"),
)
# 2b. tempfile 落点钉死（2026-10-15）：本机 `%TEMP%` 对 Python 子进程不可写
#     （实测 `PermissionError [Errno 13]`；同一目录从 pwsh 可写 ⇒ 是该子进程令牌的
#     属性，不是目录 ACL）⇒ `tempfile` 逐候选目录探测全部失败后**回退到 CWD**，而
#     CWD 就是仓库根。项目代码侧已在 `config/settings.py` 钉死 `tempfile.tempdir`，
#     但 **pytest 自身的全局捕获**（`_pytest/capture.py:493` 的 `NamedTemporaryFile`）
#     在 conftest 之后、任何项目 import 之前就可能建文件 ⇒ 根目录残留 `tmp*`
#     （实测 `stray = ['tmp4h0mhmt4', 'tmpalha8g54']`）。必须在**本文件最顶部**再钉一次。
_TMP_FALLBACK = os.path.join(PROJECT_ROOT, "_runtime_cache", "tmp")
try:
    os.makedirs(_TMP_FALLBACK, exist_ok=True)
    import tempfile as _tempfile  # noqa: E402 - 必须尽早生效，不能等到文件末尾
    _tempfile.tempdir = _TMP_FALLBACK
except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
    pass
# 2c. 同一落点也要过继给**子进程**（2026-10-18）
#     为什么 2b 不够：`tempfile.tempdir` 是**本进程的 Python 属性**，`subprocess` /
#     `os.exec*` 起的子进程**只继承环境变量**、不继承 Python 属性 ⇒ 子进程里
#     `tempfile` 又回到「逐候选探测 ⇒ 全失败 ⇒ 回退 CWD」，而 CWD 就是仓库根。
#     凭什么这么判断（本机实证，仓库根执行）：
#       $ ./venv/Scripts/python.exe -c "import tempfile; print(tempfile.gettempdir())"
#       C:\Users\39624\Desktop\pentest_platform        # 回退到 CWD，不是临时目录
#       子进程内实测：TEMP=C:\Users\39624\AppData\Local\Temp  TMP=同上  TMPDIR=None
#                     gettempdir()            = C:\Users\39624\Desktop\pentest_platform
#                     NamedTemporaryFile().name = C:\Users\39624\Desktop\pentest_platform\tmpe4vuvyul
#       （`TEMP`/`TMP` 指向 Python 子进程打不开的目录 ⇒ 候选全废 ⇒ 回退 CWD。全仓
#        grep `environ["TEMP"]` / `environ["TMPDIR"]` / `setdefault("TMP"...)` 命中 0。）
#     后果：凡测试 spawn 的子进程（`tests/test_re_static_guard.py` 里以 `cwd=REPO_ROOT`
#     起的子 pytest、任何 `sys.executable -c ...`）都在**仓库根**留 0 字节 `tmpXXXX`，
#     同一次会话里就把兄弟用例 `tests/test_layout_guard.py::test_root_is_clean`
#     （`{p.name for p in ROOT.iterdir()} - ALLOWED_ROOT_ITEMS`）判红。本仓库立场是
#     「flaky 测试比没有测试更坏，它会训练人忽略红色」⇒ 在**生产者**侧修，不放宽守卫。
#     同源处理（都是「子进程必须拿到可写 TEMP/TMP/TMPDIR」这一件事）：
#       `src/vulnclaw/config/settings.py:1789-1813` —— 把 `tempfile.tempdir` 与 `TMP_DIR`
#         双钉到 `_runtime_cache/tmp`（覆盖本进程的 ~25 个 tempfile 调用点）；
#       `src/vulnclaw/code/engines/trivy_adapter.py:40` —— 显式用 `settings.TMP_DIR`
#         覆盖三个变量给 trivy 子进程，否则 trivy 建临时目录失败 ⇒ rc=1 ⇒ 伪装成「0 个发现」。
#     幂等且顺序安全：这里是**覆盖式赋值**（不能用 `setdefault` —— 既有 `TEMP`/`TMP` 正是
#     坏值，setdefault 会把它留下），重复 import / 重复运行结果一致；位置紧随 2b、在任何
#     spawn 之前生效，且**不动**下面 3~6 节既有的 env 设定顺序。
try:
    os.makedirs(_TMP_FALLBACK, exist_ok=True)
except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
    pass
os.environ["TEMP"] = _TMP_FALLBACK
os.environ["TMP"] = _TMP_FALLBACK
os.environ["TMPDIR"] = _TMP_FALLBACK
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


# 8. 每个用例前后**保存并还原** core/coverage 的进程级账本单例（2026-10-13）。
#    `coverage._LEDGER` 是模块级单例（core/coverage.py:290）。任何用例一旦创建账本
#    （`reset_coverage_ledger()` / `get_coverage_ledger()`），本进程内**所有后续用例**
#    都会看到它 ⇒ `coverage_verdict()` 从 `None` 变成「账本存在，但可能自陈覆盖不足」。
#
#    受害方是 `core/finding_lifecycle.py:_coverage_gate()`（SP10-D2）：它把
#    `available ∧ complete ∧ clean_claim_allowed` 当作「有资格做否定性断言」的证据，
#    账本里只要留有一条 `blocked` 行就判 False ⇒ 基线独有项被如实降级成「未确认」，
#    于是 `tests/test_finding_lifecycle.py` 的三条断言在**全量跑**时红、**单跑**必绿。
#    实测：`pytest tests/test_ad_enum_guard.py::test_unauthorized_scan_records_blocked
#    tests/test_finding_lifecycle.py` ⇒ 3 failed；反序 ⇒ 12 passed。
#
#    ⚠️ 必须**保存并还原 `_LEDGER` 引用本身**，不能改成调 `reset_coverage_ledger()`：
#    后者建一本**空**账本（`available=False`），与「账本从未创建」（`None`）不是同一
#    语义，受害方依旧拿不到证据 ⇒ 三条红照旧。
#    ⚠️ 也不能只还原一次就以为够：污染源是**一类**（`tests/test_ad_enum_guard.py:1124`、
#    `tests/test_p3_batch2.py:634/:699` 都只 reset 不还原）⇒ 必须在**每个用例**边界收口。
@pytest.fixture(autouse=True)
def _restore_coverage_ledger():
    from vulnclaw.core import coverage as _cov

    saved = _cov._LEDGER
    try:
        yield
    finally:
        _cov._LEDGER = saved

# 9. 每个用例把 finding_funnel 账本重定向到临时目录（2026-10-17）。
#    为什么：orchestrator._funnel_summary 用**相对路径**落盘
#    (_runtime_cache/metrics/finding_funnel.jsonl)，pytest 一跑就写进生产账本。
#    实测 1778 行里 1766 行是测试产物（target="" / engine_hits=0）⇒ 生产指标被
#    淹没，任何"这次优化有没有效"的对比都失去意义。
#    在此统一重定向，任何会触达 _funnel_summary 的用例都不必各自处理。
@pytest.fixture(autouse=True)
def _isolate_funnel_ledger(tmp_path):
    from vulnclaw.ai.orchestration import orchestrator as _orch

    saved = _orch.FUNNEL_LEDGER_PATH
    _orch.FUNNEL_LEDGER_PATH = str(tmp_path / "finding_funnel.jsonl")
    try:
        yield
    finally:
        _orch.FUNNEL_LEDGER_PATH = saved



# 10. 每个用例重置 OOB 模块级可变状态（2026-10-24）。
#     为什么：oob_channel.py 有多个 global 状态（_ITSH_FAIL_STREAK /
#     _OOB_CHANNEL_DOWN_UNTIL / _LOCAL_LISTENER / _OOB_INDEX_LOADED /
#     _OOB_WATCH_TASK 等）。任一用例把它们改成「通道不可用」，后续用例就会
#     继承该状态 ⇒ 单跑全绿、全量跑一片红。
#     实证（2026-10-24 全量回归 29 failed 的逐个排查）：
#       - test_engine_fixtures 单跑 21 passed，全量跑 7 failed
#       - test_z24_oob_evidence 单跑 9 passed，全量跑 6 failed
#       - test_oob_channel + z24 一起跑 41 passed
#     ⇒ 不是产品缺陷，是测试隔离缺陷。这里统一在用例前后复位。
#     只调用生产代码自带的重置函数，不直接碰私有变量（避免与实现耦合）。
@pytest.fixture(autouse=True)
def _reset_oob_globals():
    def _reset():
        try:
            from vulnclaw.core import oob_channel as _oc
            for _fn in ("reset_oob_breaker", "reset_injections"):
                _f = getattr(_oc, _fn, None)
                if callable(_f):
                    _f()
            # 2026-10-25 决定性修复（本轮定位到真污染源）：
            # _run_oob_scan 在 settings.oob_base_url 与 local_oob_ldap_base() 都非空时
            # 走「本地回环」分支、完全不碰 OOBChannel => 测试 mock 的 OOBChannel 失效，
            # 断言必然红。而 enable_local_oob() 会把 _LOCAL_LDAP_BASE 设为
            # ldap://127.0.0.1:<port>，且**只在 disable_local_oob() 里清空**，
            # 任一用例启过本地监听就永久污染后续所有 OOB 测试。
            # 这解释了「单跑全绿、全量全红」与「-n 2 单文件不复现」两个现象。
            _dis = getattr(_oc, "disable_local_oob", None)
            if callable(_dis):
                _dis()
            from vulnclaw.config import settings as _st
            _st.oob_base_url = ""
            _st.oob_hits_file = ""
        except Exception:  # noqa: BLE001 - 复位失败不得阻断用例
            pass
    _reset()
    try:
        yield
    finally:
        _reset()



# 11. 每个用例清理 HTTP 去重缓存（2026-10-25）。
#     为什么：core/utils.py:1538 的 _DEDUP_SEEN 是**模块级全局字典**，
#     记录 TTL 内已发过的 (method,url,body,cookie)。它按设计是进程级缓存，
#     但测试之间共享它会制造跨用例污染：前一个用例发过某个 URL，
#     后一个用例断言「这个 URL 应该没被去重过」就会红。
#     实证：test_endpoint_discovery_dedup 单跑 4 passed，全量跑 1 failed。
#     与 _reset_oob_globals 同一类修法（模块级可变状态必须在用例间复位）。
#     只清这一个字典，不动 http_dedup_enabled 等配置项（那是 monkeypatch 的职责）。
# 12. aiohttp Unclosed client session stderr noise suppression (2026-12-11 R10.8).
#     aiohttp ClientSession.__del__ prints to stderr via the loop exception handler;
#     it pushes the pytest summary line out of view (root cause of swallowed
#     grep summaries). Tests use asyncio.run all over, so per-fixture close is
#     not feasible. Fix: global policy installs an exception handler on every
#     new loop that demotes 'Unclosed client/connector/response' noise to debug;
#     everything else keeps default behavior. Pure output-layer governance.
import asyncio as _asyncio
import warnings
import logging as _logging

_NOISE_PREFIXES = ("Unclosed client session", "Unclosed connector", "Unclosed response")
_noise_logger = _logging.getLogger("vulnclaw.pytest.aiohttp_noise")


class _NoiseFilterPolicy(_asyncio.DefaultEventLoopPolicy):
    def new_event_loop(self):
        loop = super().new_event_loop()

        def _handler(loop, context):
            msg = str(context.get("message", ""))
            if msg.startswith(_NOISE_PREFIXES):
                _noise_logger.debug("%s", msg)
                return
            loop.default_exception_handler(context)

        loop.set_exception_handler(_handler)
        return loop


with warnings.catch_warnings():
    # 2026-12-11 R10.8: Python 3.14 deprecates the policy API; the deprecation
    # warning itself is noise in pytest output. Scoped suppression: applies only
    # to this one-time policy installation, not to test code.
    warnings.simplefilter("ignore", DeprecationWarning)
    _asyncio.set_event_loop_policy(_NoiseFilterPolicy())


@pytest.fixture(autouse=True)
def _reset_http_dedup_cache():
    def _clr():
        try:
            from vulnclaw.core import utils as _u
            _seen = getattr(_u, "_DEDUP_SEEN", None)
            if isinstance(_seen, dict):
                _seen.clear()
        except Exception:  # noqa: BLE001 - 复位失败不得阻断用例
            pass
    _clr()
    try:
        yield
    finally:
        _clr()
