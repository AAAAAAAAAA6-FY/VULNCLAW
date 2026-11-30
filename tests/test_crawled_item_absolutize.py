# SPDX-License-Identifier: AGPL-3.0-or-later
"""R18 归零根因回归守卫：端点池相对路径必须归一为绝对 URL。

现象（R18 对账 79.2%，15 条注入类 GT 全 FN）：brief[crawled_endpoints] 173 条
里 138 条是裸相对路径（/xss-attr、/sqli-blind、/deser-dotnet、/secrets.js …），
taskgen 原样写进 task[target]；执行层 core.utils.build_attack_url 首行
ensure_scheme(base_url, https)（core/utils.py:4290）把 /xss-attr 补成
https://xss-attr —— 把路径当主机名，注入类引擎必然打空。

修法：phases_taskgen._absolutize_crawled_item 在预算队列入口做消费侧归一。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import pytest

from vulnclaw.ai.orchestration.phases.phases_taskgen import _absolutize_crawled_item

BASE = LAB_BASE + "/"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("/xss-attr", LAB_BASE + "/xss-attr"),
        ("/sqli-blind", LAB_BASE + "/sqli-blind"),
        ("/static/jquery-1.7.1.js", LAB_BASE + "/static/jquery-1.7.1.js"),
        ("/api/order", LAB_BASE + "/api/order"),
    ],
)
def test_relative_path_becomes_absolute(raw, expected):
    assert _absolutize_crawled_item(raw, BASE) == expected


def test_absolute_url_unchanged():
    u = LAB_BASE + "/cors"
    assert _absolutize_crawled_item(u, BASE) == u


def test_protocol_relative_gets_scheme_from_base():
    assert _absolutize_crawled_item("//evil.test/a", BASE) == "http://evil.test/a"


def test_dict_entry_returns_new_dict_with_absolutized_url():
    item = {"url": "/deser-php?data=1", "params": ["data"]}
    out = _absolutize_crawled_item(item, BASE)
    assert out["url"] == LAB_BASE + "/deser-php?data=1"
    assert out["params"] == ["data"]
    # 不就地改写原条目（报告仍导出 recon 原始形态）
    assert item["url"] == "/deser-php?data=1"


def test_dict_absolute_entry_not_copied():
    item = {"url": LAB_BASE + "/sqli?id=1", "params": ["id"]}
    assert _absolutize_crawled_item(item, BASE) is item


@pytest.mark.parametrize("raw", ["", None, 123])
def test_falsy_or_non_url_passthrough(raw):
    assert _absolutize_crawled_item(raw, BASE) == raw


def test_missing_base_fails_open_keeps_original():
    # base 不可用时保持旧行为（交由执行层兜底），绝不抛错、绝不吞条目
    assert _absolutize_crawled_item("/xss-attr", "") == "/xss-attr"
    assert _absolutize_crawled_item("/xss-attr", None) == "/xss-attr"


def test_non_leading_slash_relative_passthrough():
    # 非 /-开头且非绝对 URL 的形态（脏数据）原样返回
    assert _absolutize_crawled_item("api/order", BASE) == "api/order"


def test_build_attack_url_host_no_longer_broken():
    """端到端：归一后的 target 过 build_attack_url 必须保住 origin。"""
    from vulnclaw.core.utils import build_attack_url

    target = _absolutize_crawled_item("/xss-attr", BASE)
    url = build_attack_url(target, "q", "<script>x</script>")
    assert url.startswith(LAB_BASE + "/xss-attr?")
