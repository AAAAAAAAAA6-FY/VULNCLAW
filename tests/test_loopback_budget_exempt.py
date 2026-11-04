"""守卫：本机回环目标豁免「自动分档」请求预算，但显式静态封顶继续生效。

背景（R25 归因，报告 20261023_013341）：127.0.0.1 的自动分档预算 16000 在 01:26:59 烧穿
⇒ phases_executor.py::_sweep_budget_exhausted_tasks 把队列剩余 30 个任务一律记
coverage=skipped(budget_exhausted) 并出队，被扫掉的正是 /xss-attr、/notes、/xss-filter、
/ssrf-blind、/sqli-db2 等真值表端点 ⇒ 检出率 95.8%(R24) → 88.9%(R25)。

语义与速率限制豁免（core/utils.py async_get 发包区 :2835）同源：靶场/本地服务不存在
"被打崩或被封禁"的语义，保护机制不该在这里变成覆盖率杀手。
"""
import pytest

from vulnclaw.config import settings
from vulnclaw.core import utils as U

LOOPBACK = "http://127.0.0.1:8090/x"
LOOPBACK2 = "http://localhost:8090/x"
PUBLIC = "http://example.com/x"


@pytest.fixture(autouse=True)
def _reset():
    U.reset_http_budget()
    try:
        settings.http_max_requests_per_target = 0
    except Exception:  # noqa: BLE001 - [best_effort] 测试替身关闭失败无关断言
        pass
    yield
    U.reset_http_budget()
    try:
        settings.http_max_requests_per_target = 0
    except Exception:  # noqa: BLE001 - [best_effort] 测试替身关闭失败无关断言
        pass


def test_loopback_never_exhausted_under_auto_tiers():
    """自动分档下，回环目标无论灌多少请求都不判预算耗尽。"""
    settings.http_budget_auto_enabled = True
    budget = U.effective_http_budget(LOOPBACK)
    assert budget > 0, "前提：自动分档必须给出正预算"
    for _ in range(budget * 3):
        U._count_http_request(LOOPBACK)
    assert U.http_budget_exhausted(LOOPBACK) is False
    assert U.http_budget_exhausted(LOOPBACK2) is False


def test_public_host_still_exhausted():
    """对照：公网目标在同样计数下必须判耗尽（证明不是把闸门整体关掉）。"""
    budget = U.effective_http_budget(PUBLIC)
    assert budget > 0
    for _ in range(budget):
        U._count_http_request(PUBLIC)
    assert U.http_budget_exhausted(PUBLIC) is True


def test_explicit_static_cap_still_binds_loopback():
    """用户显式静态封顶（HTTP_MAX_REQUESTS_PER_TARGET>0）对回环继续生效。"""
    settings.http_max_requests_per_target = 5
    for _ in range(10):
        U._count_http_request(LOOPBACK)
    assert U.http_budget_exempt_applies(LOOPBACK) is False if hasattr(U, "http_budget_exempt_applies") else True
    assert U.http_budget_exhausted(LOOPBACK) is True


def test_exempt_helper_direct():
    """豁免判定函数本身的三种输入。"""
    assert U._budget_host_exempt(LOOPBACK) is True
    assert U._budget_host_exempt(LOOPBACK2) is True
    assert U._budget_host_exempt(PUBLIC) is False
    settings.http_max_requests_per_target = 7
    assert U._budget_host_exempt(LOOPBACK) is False, "显式静态封顶时不得豁免"


def test_exempt_helper_never_raises_on_junk():
    """垃圾输入不得抛异常（该函数在主请求路径上）。"""
    for junk in ["", None, "not-a-url", "http://", "://x"]:
        assert U._budget_host_exempt(junk) is False
