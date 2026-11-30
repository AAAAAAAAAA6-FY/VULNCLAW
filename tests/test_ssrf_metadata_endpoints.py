# -*- coding: utf-8 -*-
"""云元数据（IMDS）端点清单守卫：单点维护 + 新增防护点不漏登记。

背景：`core/utils.py::CLOUD_METADATA_ENDPOINTS` 是全厂商云元数据端点的**唯一权威清单**
（AWS / GCP / Azure / 阿里云 / 腾讯云 / OpenStack）。历史上元数据地址散落在多处硬编码，
P1-5 已把三个引擎的 payload / 探测目标收敛到该清单；本组用例把这个"收敛"锁死，防回退：

  A清单结构合法（可解析出 host、label 非空、URL 无重复、六厂商族齐全）；
  B 清单里的**每个**主机都被沙箱出口防护拒绝 —— 这是"新增厂商只改一处"的活体证明；
  C 防护位置登记：`_metadata_deny_hosts()`（沙箱出口拒绝集）覆盖清单全集，且其自身的
    扩展主机（Oracle Cloud / AWS IMDS IPv6）在权威清单之外这件事被显式记账；
  D 消费方仍接线：SSRF 引擎 payload ⊇ 清单、云容器暴露引擎 CLOUD_META == 清单、
    业务逻辑引擎的厂商桶并集 == 清单（既不漏也不多）；
  E **新增防护点不漏登记**：src/ 下任何出现元数据字面量的文件都必须在
    `_CLASSIFIED_SITES` 里登记分类（authority / protection / data / text），
    否则判红 —— 这是"清单声称单点维护，但新代码又硬编码一遍"的结构性守卫。
"""
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "vulnclaw"


# ============================================================
# 元数据字面量识别 + 已分类位置登记表
# ============================================================
_METADATA_LITERAL_RE = re.compile(
    r"169\.254\.169\.254"
    r"|100\.100\.100\.200"
    r"|metadata\.google\.internal"
    r"|192\.0\.0\.192"
    r"|fd00:ec2::254"
)

# kind 语义：
#   authority   = 权威清单本体
#   protection  = **防护点**：拦截/拒绝访问这些地址，必须接清单（漏登记 = 防护缺口）
#   data        = 检测 payload / 规则数据（payload 语义要求字面量稳定，不得改成派生值）
#   text        = 展示/提示文本（知识库正文、报告修复建议、模块 docstring）
_CLASSIFIED_SITES = {
    "core/utils.py": ("authority", "CLOUD_METADATA_ENDPOINTS 定义处"),
    "core/sandbox.py": ("protection", "沙箱 shell 出口拒绝集：_metadata_deny_hosts() 由清单派生"),
    "engines/net_ssrf_engines.py": ("data", "XXE payload 里的元数据 URL 字面量（SSRF payload 段已走清单）"),
    "engines/framework_zero_day_engines_2.py": ("data", "AWS IMDSv2 令牌端点（需自定义请求头，非纯 GET payload）+ docstring"),
    "engines/input_business_engines.py": ("data", "_build_cloud_metadata 内部的厂商归类匹配键（清单本身已统一）"),
    "engines/net_engines.py": ("text", "re-export 兼容壳的模块 docstring（实现已搬到 net_ssrf_engines.py）"),
    "deepsec/exploit_chain.py": ("data", "危险模式主动利用目标 + 响应特征判定（payload 语义）"),
    "core/knowledge.py": ("text", "LLM 知识库正文（提示词必须稳定字面量）"),
    "core/report_generator.py": ("text", "修复建议展示文案"),
    "core/vulnspec/builtin.py": ("text", "声明式漏洞描述与修复建议文本"),
    "core/data/payload_pool.yaml": ("data", "payload 数据文件"),
    "ai/orchestration/evidence_pack.py": ("text", "证据截取命中关键词"),
    "ai/orchestration/phases/phases_report.py": ("text", "报告修复建议文案"),
}

# 权威清单之外的元数据主机：Oracle Cloud / AWS IMDS IPv6。
# 刻意不并入清单（会改动 SSRF payload 集），但必须在防护侧存在 —— 由 sandbox 显式登记。
_EXTRA_METADATA_HOSTS = ("192.0.0.192", "fd00:ec2::254")


@pytest.fixture(scope="module")
def endpoints():
    from vulnclaw.core.utils import CLOUD_METADATA_ENDPOINTS

    return tuple(CLOUD_METADATA_ENDPOINTS)


def _hosts(endpoints):
    return {(urlsplit(u).hostname or "").strip().lower() for u, _ in endpoints}


def _url_for(host: str) -> str:
    """IPv6 字面量必须加方括号才是合法 URL（`http://fd00:ec2::254/` 会被 urlsplit
    解析成 host=fd00，属既有解析口径，不是防护缺口）。"""
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{h}/latest/meta-data/"


# ============================================================
# A. 清单结构合法性
# ============================================================
def test_list_entries_are_wellformed(endpoints):
    """每条必须是 (http(s) URL, 非空 label)，URL 可解析出主机，无重复条目。"""
    assert endpoints, "权威清单为空"
    seen_urls = set()
    seen_labels = set()
    for url, label in endpoints:
        assert isinstance(url, str) and isinstance(label, str), (url, label)
        assert url.lower().startswith("http://"), f"元数据端点应为 http（IMDS 不支持 https）: {url}"
        host = urlsplit(url).hostname
        assert host, f"无法解析主机: {url}"
        assert label.strip(), f"缺少厂商标签: {url}"
        assert url not in seen_urls, f"清单内重复条目: {url}"
        assert label not in seen_labels, f"厂商标签重复（无法区分条目）: {label}"
        seen_urls.add(url)
        seen_labels.add(label)


def test_vendor_families_present(endpoints):
    """六厂商族齐全（收敛背景里点名的就是这六家，缺一即覆盖回退）。"""
    joined = " ".join(u for u, _ in endpoints).lower()
    for needle, family in (
        ("169.254.169.254/latest/meta-data/", "aws"),
        ("169.254.169.254/metadata/instance", "azure"),
        ("metadata.google.internal", "gcp"),
        ("100.100.100.200", "aliyun"),
        ("169.254.169.254/metadata/v1/", "tencent"),
        ("openstack", "openstack"),
        # 2026-10-04 扩容后新增的三个攻击面。**必须精确到完整 URL，不能只钉 host**。
        # 实测教训：初版写成 ("169.254.170.2", "aws-ecs-task") 这类 **host 级子串**断言，
        # 删掉 `/v2/credentials` 后 `/v2/metadata` 仍然含该子串 ⇒ **守卫不报、exit=0**，
        # 洞就这么留着。只有精确 URL 才能保证"删任意一条都被抓到"。
        ("http://168.63.129.16/", "azure-wireserver"),
        ("http://169.254.170.2/v2/credentials", "aws-ecs-credentials"),
        ("http://169.254.170.2/v2/metadata", "aws-ecs-metadata"),
    ):
        assert needle in joined, f"权威清单缺 {family} 厂商端点（{needle}）"


# ============================================================
# B. 清单 → 沙箱出口防护（单点维护的收益证明）
# ============================================================
def test_every_listed_host_denied_by_sandbox(endpoints):
    """清单里每个主机都必须被沙箱出口闸门拒绝（含 host 直给的非 URL 形态）。"""
    from vulnclaw.core.sandbox import _egress_target_denied

    for host in sorted(h for h in _hosts(endpoints) if h):
        assert _egress_target_denied(f"http://{host}/latest/meta-data/") is True, f"URL 形态未拦: {host}"
        assert _egress_target_denied(f"{host}:80") is True, f"host:port 形态未拦: {host}"
        assert _egress_target_denied(host.upper()) is True, f"大写形态未拦: {host}"


def test_listed_host_blocked_through_egress_guard(endpoints):
    """走真实出口闸门（_egress_guard）也必须拦得住，不只是内部判定函数。"""
    from vulnclaw.config.settings import settings
    from vulnclaw.core.sandbox import _egress_guard

    old = settings.sandbox_egress_guard
    try:
        settings.sandbox_egress_guard = True
        for url, _label in endpoints:
            reason = _egress_guard("curl", [url])
            assert reason, f"沙箱出口未拦截清单端点: {url}"
    finally:
        settings.sandbox_egress_guard = old


def test_extra_metadata_hosts_still_denied():
    """Oracle Cloud / AWS IMDS IPv6 不在权威清单，但出口防护不得因此漏拦。"""
    from vulnclaw.core.sandbox import _egress_target_denied

    for host in _EXTRA_METADATA_HOSTS:
        assert _egress_target_denied(_url_for(host)) is True, f"扩展元数据主机未拦（URL 形态）: {host}"
        bare = f"[{host}]" if ":" in host else host
        assert _egress_target_denied(bare) is True, f"扩展元数据主机未拦（裸主机形态）: {host}"


# ============================================================
# C. 防护位置登记完整性
# ============================================================
def test_sandbox_deny_set_covers_registry(endpoints):
    """沙箱拒绝集必须**包含清单全集**（清单新增厂商 → 出口自动覆盖）。"""
    from vulnclaw.core.sandbox import _metadata_deny_hosts

    listed = _hosts(endpoints)
    assert listed, "清单解析不出任何主机"
    missing = listed - set(_metadata_deny_hosts())
    assert not missing, f"清单主机未纳入沙箱出口拒绝集: {sorted(missing)}"


def test_sandbox_deny_set_subset_of_registry_plus_extras(endpoints):
    """反向：防护侧出现的元数据主机，必须能追溯到清单或显式扩展（不得出现私货）。"""
    from vulnclaw.core.sandbox import _EXTRA_METADATA_HOSTS as sandbox_extras
    from vulnclaw.core.sandbox import _metadata_deny_hosts

    assert tuple(sandbox_extras) == _EXTRA_METADATA_HOSTS, "沙箱扩展集与守卫登记不一致"
    allowed = _hosts(endpoints) | {h.lower() for h in sandbox_extras}
    extra = sorted(set(_metadata_deny_hosts()) - allowed)
    assert not extra, f"沙箱拒绝集出现未登记的元数据主机: {extra}"
    listed = _hosts(endpoints)
    assert not listed & {h.lower() for h in sandbox_extras}, (
        "扩展主机已进权威清单 ⇒ 请同步删除 _EXTRA_METADATA_HOSTS 里的重复项"
    )


# ============================================================
# D. 消费方仍接线（防止"声明≠接线"）
# ============================================================
def test_ssrf_engine_payloads_cover_registry(endpoints):
    from vulnclaw.engines.net_ssrf_engines import SSRFEngine

    payload_urls = {p[0] for p in SSRFEngine.payloads}
    missing = [u for u, _ in endpoints if u not in payload_urls]
    assert not missing, f"SSRF 引擎 payload 未覆盖清单端点: {missing[:5]}"


def test_cloud_container_engine_uses_registry(endpoints):
    from vulnclaw.engines.framework_zero_day_engines_2 import CloudAndContainerExposureEngine

    assert tuple(CloudAndContainerExposureEngine.CLOUD_META) == tuple(endpoints), (
        "云容器暴露引擎探测目标已与权威清单脱钩"
    )


def test_business_engine_buckets_match_registry(endpoints):
    """业务逻辑引擎的厂商桶并集 == 清单（既不漏也不多 ⇒ 完全由清单派生）。"""
    from vulnclaw.engines.input_business_engines import CLOUD_METADATA

    union = [u for urls in CLOUD_METADATA.values() for u in urls]
    assert sorted(union) == sorted(u for u, _ in endpoints), (
        "业务逻辑引擎 CLOUD_METADATA 与权威清单不一致"
    )
    assert len(union) == len(set(union)), "同一端点被归入多个厂商桶"
    assert set(CLOUD_METADATA) >= {"aws", "gcp", "azure", "aliyun"}, sorted(CLOUD_METADATA)


# ============================================================
# E. 新增防护点/硬编码点不漏登记
# ============================================================
def _literal_sites():
    """扫出 src/ 下所有含元数据字面量的文件（相对 SRC 的 posix 路径）。"""
    hits = {}
    for path in sorted(SRC.rglob("*")):
        if path.suffix not in (".py", ".yaml", ".yml"):
            continue
        if "__pycache__" in path.parts:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:  # pragma: no cover - 防御性：非 UTF-8 文件跳过
            continue
        if _METADATA_LITERAL_RE.search(text):
            hits[path.relative_to(SRC).as_posix()] = [
                i + 1 for i, line in enumerate(text.splitlines()) if _METADATA_LITERAL_RE.search(line)
            ]
    return hits


def test_all_metadata_literal_sites_are_classified():
    """新增防护点若硬编码元数据地址而未登记 → 判红（分类缺失 = 清单会被绕过）。"""
    sites = _literal_sites()
    unregistered = sorted(set(sites) - set(_CLASSIFIED_SITES))
    assert not unregistered, (
        "以下文件出现云元数据端点字面量但未在 tests/test_ssrf_metadata_endpoints.py"
        f"::_CLASSIFIED_SITES 登记分类: {unregistered}（命中行: "
        f"{ {k: sites[k] for k in unregistered} }）"
    )


def test_classified_sites_still_exist():
    """登记表里的路径必须真实存在（文件改名/删除后同步登记表，避免守卫空转）。"""
    missing = sorted(p for p in _CLASSIFIED_SITES if not (SRC / p).is_file())
    assert not missing, f"_CLASSIFIED_SITES 登记的文件已不存在: {missing}"


def test_classified_kinds_are_known():
    valid = {"authority", "protection", "data", "text"}
    bad = {p: k for p, (k, _why) in _CLASSIFIED_SITES.items() if k not in valid}
    assert not bad, f"未知分类 kind: {bad}"