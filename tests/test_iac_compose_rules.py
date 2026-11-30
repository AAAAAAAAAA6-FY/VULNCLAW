# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""compose 原生规则通道测试（内联夹具，不依赖网络语料 / trivy 二进制）。

覆盖面（对应 docs/reports/CORPUS_VULHUB_DEPTH §7 建议②）：
  · 正例：privileged / host 命名空间 / docker.sock 挂载 / 宿主 bind mount /
    弱口令 env（含已知库镜像缺凭据变量）/ 端口发布（含 docker API 端口升 High）/
    浮动 tag；
  · 负例：干净 compose（pinned tag / 命名卷 / 无发布端口 / 无凭据 env）零检出；
  · 坏格式容错：坏 YAML 以 metadata 可见降级，绝不炸引擎、绝不静默；
  · 通道独立性：trivy 缺席 / executed=False 时 compose 通道照常产出；
  · 合并去重：同一 (file, line) trivy 优先，compose 侧去重不双计；
  · PyYAML 缺席兜底：最小文本规则仍能检出核心模式；
  · 行号来自 YAML 节点 mark（file:line 可复核）。
"""
import asyncio
from pathlib import Path

import pytest

import vulnclaw.engines.iac_misconfig_engine as iac_mod
from vulnclaw.engines.iac_misconfig_engine import IacMisconfigEngine

COMPOSE_FULL = """\
version: "2"
services:
  web:
    image: vulhub/nginx:1.25.3
    privileged: true
    pid: "host"
    ports:
      - "8080:80"
      - "2375:2375"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./www:/usr/share/nginx/html
    environment:
      - WORDPRESS_DB_PASSWORD=root
      - API_TOKEN=${API_TOKEN}
"""

COMPOSE_WEAK_ENV = """\
version: "2"
services:
  db:
    image: vulhub/postgres:9.6.7
    environment:
      POSTGRES_PASSWORD: postgres
"""

COMPOSE_MISSING_ROOT_PW = """\
version: "2"
services:
  mysql:
    image: mysql:5.5.23
    ports:
      - "3306:3306"
"""

COMPOSE_CLEAN = """\
version: "2"
services:
  web:
    image: nginx:1.25.3
    expose:
      - "80"
    volumes:
      - pgdata:/var/lib/postgresql/data
  cache:
    image: redis:7.2.4
"""

COMPOSE_FLOATING = """\
services:
  app:
    image: nginx
  worker:
    image: mysql:5
"""

COMPOSE_HOST_NS = """\
services:
  app:
    image: alpine:3.19
    network_mode: host
    ipc: host
"""

COMPOSE_BAD = """\
services:
  web:
   image: "nginx:1.25
    ports:
\t- [broken
  : : :
"""

COMPOSE_PRIV_AT_LINE5 = """\
version: "2"
services:
  web:
    image: nginx:1.25.3
    privileged: true
"""


def _make_dir(tmp_path: Path, text: str, name: str = "docker-compose.yml") -> Path:
    d = tmp_path / "iac_sample"
    d.mkdir(exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")
    return d


def _run_engine(d: Path) -> list:
    return asyncio.run(IacMisconfigEngine().scan(str(d), None))


def _stub_trivy_ok(monkeypatch, scanned=0):
    """trivy 正常执行但扫不到文件 —— 隔离真实 trivy，聚焦 compose 通道。"""
    from vulnclaw.code.engines.trivy_adapter import TrivyAdapter, TrivyScanResult
    import vulnclaw.core.utils as utils
    from vulnclaw.core.settings import settings

    async def _fake(self, path, scanners=None):
        return TrivyScanResult(findings=[], resolutions=[], scanned_files=scanned,
                               hit_count=0, executed=True)

    monkeypatch.setattr(TrivyAdapter, "scan_report", _fake)
    monkeypatch.setattr(utils, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(settings, "enable_sast", True)


def _detections(out):
    return [f for f in out if str(f.get("type", "")).startswith("iac_misconfig_")
            and f.get("rule_id")]


def test_full_compose_hits_six_rule_families(tmp_path, monkeypatch):
    """privileged/PID host/sock 挂载/bind mount/弱口令 env/端口发布 全家族命中。"""
    _stub_trivy_ok(monkeypatch)
    d = _make_dir(tmp_path, COMPOSE_FULL)
    out = _run_engine(d)
    dets = _detections(out)
    rids = {f["rule_id"] for f in dets}
    assert {"CM-0001", "CM-0002", "CM-0003", "CM-0004", "CM-0005", "CM-0006"} <= rids, \
        f"六族规则必须全部命中，实际 {rids}"
    by_rid = {f["rule_id"]: f for f in dets}
    assert by_rid["CM-0001"]["severity"] == "High"
    assert by_rid["CM-0003"]["severity"] == "High", "docker.sock 挂载 = High"
    assert by_rid["CM-0004"]["severity"] == "Medium", "普通 bind mount = Medium"
    assert by_rid["CM-0006"]["severity"] == "High", "2375 是 docker API 端口 ⇒ High"
    assert by_rid["CM-0001"]["misconfig_line"] == 5, "行号来自 YAML 节点 mark（file:line 可复核）"
    assert by_rid["CM-0006"]["misconfig_line"] == 8
    assert all(f["judged_by"] == "builtin:iac_misconfig" for f in dets), \
        "compose 通道是自研判据，judged_by 必须是 builtin 而非冒充 trivy"
    assert all(f.get("recommendation") for f in dets), "compose 规则自带修复建议"
    assert all("service=web" in f["evidence"] for f in dets)
    # API_TOKEN 用 secret 引用注入，不算硬编码 ⇒ 不得产出凭据条目
    assert "API_TOKEN" not in " | ".join(f["evidence"] for f in dets)


def test_weak_env_cred_and_missing_mysql_root_pw(tmp_path, monkeypatch):
    """弱默认口令 env + 已知库镜像缺凭据变量两形态都要抓到。"""
    _stub_trivy_ok(monkeypatch)
    d1 = _make_dir(tmp_path, COMPOSE_WEAK_ENV)
    out1 = _run_engine(d1)
    cred = [f for f in _detections(out1) if f["rule_id"] == "CM-0005"]
    assert cred and "弱/默认口令字面值" in cred[0]["evidence"]

    d2 = tmp_path / "iac_mysql"
    d2.mkdir()
    (d2 / "docker-compose.yml").write_text(COMPOSE_MISSING_ROOT_PW, encoding="utf-8")
    out2 = _run_engine(d2)
    dets2 = _detections(out2)
    assert any(f["rule_id"] == "CM-0005" and "未设置 MYSQL_ROOT_PASSWORD" in f["evidence"]
               for f in dets2), "mysql 镜像缺 MYSQL_ROOT_PASSWORD = 镜像默认空口令面"
    assert any(f["rule_id"] == "CM-0006" for f in dets2)


def test_clean_compose_yields_zero_detections(tmp_path, monkeypatch):
    """干净 compose（pinned tag/命名卷/无发布端口/无凭据 env）⇒ 零检出 + clean 覆盖结论。"""
    _stub_trivy_ok(monkeypatch, scanned=0)
    d = _make_dir(tmp_path, COMPOSE_CLEAN)
    out = _run_engine(d)
    assert _detections(out) == [], "干净 compose 不得有任何规则检出（FP=0 红线）"
    assert len(out) == 1 and out[0]["type"] == "iac_scan_clean"
    assert "已扫描 1 个文件，未命中规则" in out[0]["evidence"]
    assert "compose_scanned=1" in out[0]["evidence"]


def test_floating_tags_and_host_namespace(tmp_path, monkeypatch):
    _stub_trivy_ok(monkeypatch)
    d = _make_dir(tmp_path, COMPOSE_FLOATING)
    dets = _detections(_run_engine(d))
    tags = [f for f in dets if f["rule_id"] == "CM-0007"]
    assert len(tags) == 2, "nginx 无 tag + mysql:5 大版本浮动 ⇒ 两条 CM-0007"
    assert any(f["rule_id"] == "CM-0005" and "MYSQL_ROOT_PASSWORD" in f["evidence"]
               for f in dets)

    d2 = tmp_path / "iac_ns"
    d2.mkdir()
    (d2 / "docker-compose.yml").write_text(COMPOSE_HOST_NS, encoding="utf-8")
    ns = [f for f in _detections(_run_engine(d2)) if f["rule_id"] == "CM-0002"]
    assert len(ns) == 2, "network_mode: host + ipc: host ⇒ 两条 CM-0002"
    assert all(f["severity"] == "High" for f in ns)


def test_malformed_compose_tolerated_with_metadata(tmp_path, monkeypatch):
    """坏 YAML：绝不炸引擎、绝不产出规则检出、以 metadata 可见降级。"""
    _stub_trivy_ok(monkeypatch)
    d = _make_dir(tmp_path, COMPOSE_BAD)
    out = _run_engine(d)  # 不得抛异常
    assert isinstance(out, list)
    assert _detections(out) == [], "坏格式文件不得产出规则检出"
    metas = [f for f in out if f.get("type") == "iac_misconfig_metadata"]
    assert metas and "yaml 解析失败" in metas[0]["evidence"], "解析失败必须可见降级"


def test_trivy_missing_compose_channel_still_works(tmp_path, monkeypatch):
    """trivy 缺席 ⇒ compose 通道独立可用（任务硬性要求）。"""
    import vulnclaw.core.utils as utils
    from vulnclaw.core.settings import settings
    monkeypatch.setattr(utils, "get_tool_path", lambda _name: "")
    monkeypatch.setattr(settings, "enable_sast", True)
    d = _make_dir(tmp_path, COMPOSE_FULL)
    out = _run_engine(d)
    dets = _detections(out)
    assert {f["rule_id"] for f in dets} >= {"CM-0001", "CM-0003", "CM-0006"}
    assert all(f["judged_by"] == "builtin:iac_misconfig" for f in dets)


def test_trivy_failure_still_yields_compose_findings(tmp_path, monkeypatch):
    """trivy executed=False（无解析结果）不吞 compose 产出。"""
    from vulnclaw.code.engines.trivy_adapter import TrivyAdapter, TrivyScanResult
    import vulnclaw.core.utils as utils
    from vulnclaw.core.settings import settings

    async def _fake(self, path, scanners=None):
        return TrivyScanResult(executed=False, note="stdout 为空")

    monkeypatch.setattr(TrivyAdapter, "scan_report", _fake)
    monkeypatch.setattr(utils, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(settings, "enable_sast", True)
    d = _make_dir(tmp_path, COMPOSE_WEAK_ENV)
    out = _run_engine(d)
    assert any(f["rule_id"] == "CM-0005" for f in _detections(out))
    assert not any(f.get("type") == "iac_scan_empty" for f in out)


def test_merge_dedupe_prefers_trivy_on_same_file_line(tmp_path, monkeypatch):
    """同一 (file, line) 已有 trivy 命中 ⇒ 保留 trivy 条目、去重 compose 侧（不双计）。"""
    from vulnclaw.code.engines.trivy_adapter import TrivyAdapter, TrivyScanResult
    import vulnclaw.core.utils as utils
    from vulnclaw.core.settings import settings

    async def _fake(self, path, scanners=None):
        return TrivyScanResult(
            findings=[{"rule_id": "DS-0012", "file": "docker-compose.yml", "line": 5,
                       "severity": "ERROR", "message": "privileged container"}],
            resolutions=["Run without --privileged"],
            scanned_files=1, hit_count=1, executed=True,
        )

    monkeypatch.setattr(TrivyAdapter, "scan_report", _fake)
    monkeypatch.setattr(utils, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(settings, "enable_sast", True)
    d = _make_dir(tmp_path, COMPOSE_PRIV_AT_LINE5)
    out = _run_engine(d)
    assert len(out) == 1, "同一 (file,line) 只保留 trivy 条目"
    assert out[0]["type"] == "iac_misconfig_DS-0012"
    assert out[0]["judged_by"] == "tool:trivy"
    assert out[0]["recommendation"] == "Run without --privileged"
    assert not any(str(f.get("rule_id", "")).startswith("CM-") for f in out)


def test_text_rules_fallback_without_yaml(tmp_path, monkeypatch):
    """PyYAML 缺席 ⇒ 最小文本规则兜底，核心模式仍可检出。"""
    _stub_trivy_ok(monkeypatch)
    monkeypatch.setattr(iac_mod, "_yaml", None)
    d = _make_dir(tmp_path, COMPOSE_FULL)
    dets = _detections(_run_engine(d))
    rids = {f["rule_id"] for f in dets}
    assert {"CM-0001", "CM-0002", "CM-0003", "CM-0004", "CM-0005", "CM-0006"} <= rids, \
        f"文本规则兜底检出不足：{rids}"
    assert any("文本规则" in f["evidence"] for f in dets)


def test_trivy_only_dir_keeps_original_coverage_semantics(tmp_path, monkeypatch):
    """无 compose 文件的目录保持覆盖口径（evidence 按通道拆分计数；2026-11-25 起
    Dockerfile 通道并入：该目录的 Dockerfile 由 CM-0008 通道扫过 ⇒ 计入 dockerfile_scanned）。"""
    _stub_trivy_ok(monkeypatch, scanned=2)
    d = tmp_path / "no_compose"
    d.mkdir()
    (d / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
    out = _run_engine(d)
    assert len(out) == 1 and out[0]["type"] == "iac_scan_clean"
    assert "已扫描 3 个文件，未命中规则" in out[0]["evidence"]
    assert "trivy_scanned=2; compose_scanned=0; dockerfile_scanned=1" in out[0]["evidence"]


def test_empty_dir_with_trivy_failed_returns_empty_list(tmp_path, monkeypatch):
    """trivy 未执行 + 无 compose 文件 ⇒ []（原「没执行」语义保留）。"""
    from vulnclaw.code.engines.trivy_adapter import TrivyAdapter, TrivyScanResult
    import vulnclaw.core.utils as utils
    from vulnclaw.core.settings import settings

    async def _fake(self, path, scanners=None):
        return TrivyScanResult(executed=False, note="stdout 为空")

    monkeypatch.setattr(TrivyAdapter, "scan_report", _fake)
    monkeypatch.setattr(utils, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(settings, "enable_sast", True)
    assert _run_engine(tmp_path) == []


# ───────────────── Dockerfile 原生规则通道（2026-11-25，CM-0008：ADD 远程 URL）─────────────────

DOCKERFILE_ADD_REMOTE = """\
FROM debian:jessie

MAINTAINER phithon <root@leavesongs.com>

ADD https://github.com/vishnubob/wait-for-it/raw/master/wait-for-it.sh /wait-for-it.sh

RUN set -ex \\
    && chmod +x /wait-for-it.sh

CMD ["/run.sh"]
"""

DOCKERFILE_ADD_LOCAL_ONLY = """\
FROM python:3.12-slim
ADD requirements.txt /app/requirements.txt
COPY app.py /app/app.py
"""

DOCKERFILE_ADD_MIXED = """\
FROM alpine:3.19
ADD https://example.com/setup.sh http://mirror.example.com/pkg.tgz /tmp/
ADD local.cfg /etc/local.cfg
ADD ["https://example.com/json-form.sh", "/usr/local/bin/json-form.sh"]
"""

DOCKERFILE_ADD_CONTINUATION = """\
FROM debian:12
ADD https://example.com/a.sh \\
    /usr/local/bin/a.sh
"""


def _make_dockerfile_dir(tmp_path: Path, text: str, sub: str = "iac_df") -> Path:
    d = tmp_path / sub
    d.mkdir(exist_ok=True)
    (d / "Dockerfile").write_text(text, encoding="utf-8")
    return d


def test_dockerfile_add_remote_url_hits_cm0008(tmp_path, monkeypatch):
    """正例：ADD https URL 远程取物 ⇒ CM-0008（Medium，行号=ADD 首物理行，builtin 出处）。"""
    _stub_trivy_ok(monkeypatch)
    d = _make_dockerfile_dir(tmp_path, DOCKERFILE_ADD_REMOTE)
    dets = _detections(_run_engine(d))
    hits = [f for f in dets if f["rule_id"] == "CM-0008"]
    assert len(hits) == 1, \
        f"CM-0008 必须恰好一条，实际 {[(f['rule_id'], f['misconfig_line']) for f in dets]}"
    f0 = hits[0]
    assert f0["severity"] == "Medium", "真值表口径：构建不可复现 ⇒ Medium（与 CM-0007 同档）"
    assert f0["misconfig_line"] == 5, "行号 = ADD 指令首物理行（与真值表 file:line 对齐）"
    assert f0["misconfig_file"] == "Dockerfile"
    assert f0["judged_by"] == "builtin:iac_misconfig", "dockerfile 通道是自研判据"
    assert "https://github.com/vishnubob/wait-for-it" in f0["evidence"]
    assert f0.get("recommendation"), "CM-0008 自带修复建议"
    assert f0.get("source_channel") == "dockerfile-native"


def test_dockerfile_add_local_not_flagged(tmp_path, monkeypatch):
    """负例：ADD 本地文件（trivy DS-0005 管辖面）⇒ 不得产出 CM-0008（FP 红线）。"""
    _stub_trivy_ok(monkeypatch)
    d = _make_dockerfile_dir(tmp_path, DOCKERFILE_ADD_LOCAL_ONLY, sub="iac_df_local")
    dets = _detections(_run_engine(d))
    assert not any(f["rule_id"] == "CM-0008" for f in dets), \
        f"本地 ADD 不得命中 CM-0008，实际 {[f['rule_id'] for f in dets]}"


def test_dockerfile_add_multi_source_json_form_and_continuation(tmp_path, monkeypatch):
    """多源 ADD 聚合一条；JSON 数组形态命中；本地源不产出；续行归一行号=首物理行。"""
    _stub_trivy_ok(monkeypatch)
    d = _make_dockerfile_dir(tmp_path, DOCKERFILE_ADD_MIXED, sub="iac_df_mixed")
    dets = _detections(_run_engine(d))
    hits = [f for f in dets if f["rule_id"] == "CM-0008"]
    lines = sorted(f["misconfig_line"] for f in hits)
    assert lines == [2, 4], \
        f"多源 ADD(行2) 与 JSON 数组(行4) 各一条、本地 ADD(行3) 不产出，实际 {lines}"
    by_line = {f["misconfig_line"]: f for f in hits}
    assert "https://example.com/setup.sh" in by_line[2]["evidence"]
    assert "http://mirror.example.com/pkg.tgz" in by_line[2]["evidence"], \
        "http 与 https 都算远程源"
    assert "json-form.sh" in by_line[4]["evidence"], "JSON 数组形态的远程源要识别"

    d2 = _make_dockerfile_dir(tmp_path, DOCKERFILE_ADD_CONTINUATION, sub="iac_df_cont")
    hits2 = [f for f in _detections(_run_engine(d2)) if f["rule_id"] == "CM-0008"]
    assert len(hits2) == 1 and hits2[0]["misconfig_line"] == 2, \
        f"续行 ADD 行号=首物理行，实际 {[(f['misconfig_line']) for f in hits2]}"


def test_dockerfile_channel_independent_of_trivy(tmp_path, monkeypatch):
    """trivy 缺席 ⇒ dockerfile 通道独立可用（与 compose 通道同一纪律）。"""
    import vulnclaw.core.utils as utils
    from vulnclaw.core.settings import settings
    monkeypatch.setattr(utils, "get_tool_path", lambda _name: "")
    monkeypatch.setattr(settings, "enable_sast", True)
    d = _make_dockerfile_dir(tmp_path, DOCKERFILE_ADD_REMOTE, sub="iac_df_notrivy")
    dets = _detections(_run_engine(d))
    assert any(f["rule_id"] == "CM-0008" for f in dets)
    assert all(f["judged_by"] == "builtin:iac_misconfig" for f in dets)


def test_rule_registry_unique_ids():
    """规则注册表：8 族（CM-0001..0008）、id 唯一、CM- 前缀。"""
    ids = [m["rule_id"] for m in iac_mod._COMPOSE_RULE_REGISTRY.values()]
    assert len(ids) == 8 and len(set(ids)) == len(ids)
    assert all(rid.startswith("CM-") for rid in ids)
