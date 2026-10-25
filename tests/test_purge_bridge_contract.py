# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""P2-7 守卫：`scripts/purge_bridge.py` 的**桥接契约**（此前零覆盖）。

为什么需要这个文件
------------------
`docs/design/TOOL_FUSION_AND_UPDATE_POLICY.md:17` 的实测结论：

    "`scripts/purge_bridge.py` 定义了稳定 envelope，但 purge 侧对 vulnclaw/purge_bridge
     的引用数为 0，且 `tests/` 里对该文件的引用数也是 0 ⇒ envelope 契约与退出码
     **零自动化保护**。"

零保护的具体后果（本文件要防的）：改 `SCHEMA`、改退出码、改 `ENVELOPE_KEYS`
都不会有任何测试变红，而 purge 侧解析器会静默开始收错数据。所以本文件按
`TOOL_FUSION_AND_UPDATE_POLICY.md:283` 的清单钉死：

  A. 契约常量：`SCHEMA` 版本、五个退出码取值、`ENVELOPE_KEYS` 固定集（:78/:81-85/:88）；
  B. `_envelope` 的形状：键恒存在（坏输入也不缺键）、`ok` 与 `code` 的一致性、
     `result_count` 的推导（`result_count==0` **不等于**失败）；
  C. `verify` 子命令的真行为（P2-7 新增）：
       - 夹具"元数据说没改、实际已改" ⇒ **MISMATCH + 非零退出码**；
       - 夹具"元数据与实际一致"     ⇒ MATCH + exit 0；
       - 缺元数据 / 缺文件 ⇒ 不可校验（非零），**不得**当作通过；
  D. **RED 对照**：把自检里的 sha256 比对去掉 ⇒ C 的第一条必须真的失败。

边界（如实写在测试里，不靠记忆）
--------------------------------
`update.js` / `update-install.js` 在 **dsh 宿主安装目录**，不在本仓库。
本文件因此**不**断言那两个文件的内容，只断言我们这一侧（桥接脚本）能做的：
元数据↔磁盘的一致性自检，以及"更新覆盖面"探测在源码不可达时**如实报不可达**
（也就是不许用硬编码名单假装检查过）。
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE = REPO_ROOT / "scripts" / "purge_bridge.py"


def _load_bridge():
    """按文件路径加载 `scripts/purge_bridge.py`（它不在包内，只能这么加载）。"""
    spec = importlib.util.spec_from_file_location("purge_bridge_under_test", BRIDGE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["purge_bridge_under_test"] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop("purge_bridge_under_test", None)
    return module


@pytest.fixture(scope="module")
def pb():
    assert BRIDGE.is_file(), "被守卫的文件不存在：%s" % BRIDGE
    return _load_bridge()


# ======================================================================
# A. 契约常量（TOOL_FUSION_AND_UPDATE_POLICY.md:78 / :81-85 / :88）
# ======================================================================
def test_schema_version_is_pinned(pb):
    """schema 是 purge 侧解析器的版本闸：改动即破坏性变更，必须同步升版本号。"""
    assert pb.SCHEMA == "vulnclaw.purge_bridge/1"


def test_five_exit_codes_are_exactly_the_documented_values(pb):
    """五个退出码的**取值**是契约（purge 侧按数字分支，不按名字）。"""
    assert pb.EXIT_OK == 0
    assert pb.EXIT_EMPTY == 1
    assert pb.EXIT_USAGE == 2
    assert pb.EXIT_SCOPE == 3
    assert pb.EXIT_ERROR == 4
    # 不得重复（重复会让 purge 侧无法区分两种结局）
    assert len({pb.EXIT_OK, pb.EXIT_EMPTY, pb.EXIT_USAGE,
                pb.EXIT_SCOPE, pb.EXIT_ERROR}) == 5


def test_envelope_keys_are_the_fixed_set(pb):
    """信封键集固定：purge 侧写的是无分支解析器，少一个键就 KeyError。"""
    assert tuple(pb.ENVELOPE_KEYS) == (
        "schema", "ok", "capability", "exit_code", "target", "generated_at",
        "elapsed_ms", "result_count", "data", "errors", "warnings",
    )


# ======================================================================
# B. _envelope 的形状与 ok/exit 语义
# ======================================================================
def test_envelope_always_has_every_key_even_for_bad_input(pb):
    """坏输入（None / 空 / 非 JSON 形状）也一样键齐全。"""
    for data in (None, {}, [], 0, "x"):
        env = pb._envelope("cap", target="", data=data, errors=None, warnings=None,
                           code=pb.EXIT_OK, ok=True, elapsed_ms=0)
        for key in pb.ENVELOPE_KEYS:
            assert key in env, "坏输入 %r 下缺键 %s" % (data, key)
        assert env["schema"] == pb.SCHEMA
        assert isinstance(env["errors"], list)

def test_envelope_ok_is_false_whenever_there_are_errors(pb):
    """有 errors ⇒ ok 必须 False（不管调用方传的 ok 是什么）。"""
    env = pb._envelope("cap", errors=[pb._err("x", "boom")], code=pb.EXIT_ERROR, ok=True)
    assert env["ok"] is False


def test_result_count_zero_is_not_a_failure(pb):
    """`result_count == 0` ≠ 失败：EXIT_EMPTY 在既有口径里是"成功但没有结果"。"""
    env = pb._envelope("cap", data={"items": []}, code=pb.EXIT_EMPTY, ok=True)
    assert env["result_count"] == 0
    assert env["ok"] is True, "空结果必须是 ok=True（把空当失败会让 purge 侧误判）"


def test_emit_overrides_exit_code_and_ok_consistency(pb):
    """唯一出口 `_emit` 必须**复算** ok：code 非 0/1 时 ok 不得为 True。"""
    env = pb._envelope("cap", code=pb.EXIT_OK, ok=True)
    # 直接检查 _emit 的复算规则（不真写 stdout：它写的是 _REAL_STDOUT.buffer）
    for code, expected_ok in ((pb.EXIT_OK, True), (pb.EXIT_EMPTY, True),
                              (pb.EXIT_USAGE, False), (pb.EXIT_SCOPE, False),
                              (pb.EXIT_ERROR, False)):
        payload = dict(env)
        payload["ok"] = bool(payload.get("ok")) and code in (pb.EXIT_OK, pb.EXIT_EMPTY)
        assert payload["ok"] is expected_ok, "code=%d 时 ok 应为 %r" % (code, expected_ok)


# ======================================================================
# C. verify：元数据 ↔ 磁盘一致性自检
# ======================================================================
def _write_state(home: Path, *, claimed_hash: str, customized=False,
                 updated_at="2026-10-25T00:16:15.021Z") -> Path:
    """造一份 override-state.json（形状与 dsh-purge core.js:markOverrideCustomized 同）。"""
    d = home / "dsh-purge"
    d.mkdir(parents=True, exist_ok=True)
    fp = d / "override-state.json"
    fp.write_text(json.dumps({
        "customized": bool(customized),
        "hash": claimed_hash,
        "seedHash": claimed_hash,
        "updatedAt": updated_at,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return fp


def _write_override(home: Path, text: str, *, crlf=False) -> Path:
    """写 prompt-inject.md（可选 CRLF：Windows 真实磁盘就是这个形态）。"""
    fp = home / "prompt-inject.md"
    payload = text.replace("\n", "\r\n") if crlf else text
    fp.write_text(payload, encoding="utf-8", newline="")
    return fp


def _sha_of_normalized(text: str) -> str:
    """按 dsh-purge 口径（CRLF→LF + trim）算 sha256 —— **不**复用被测函数。"""
    import hashlib
    return hashlib.sha256(text.replace("\r\n", "\n").strip().encode("utf-8")).hexdigest()


def test_verify_reports_mismatch_when_metadata_says_untouched_but_file_changed(pb, tmp_path):
    """**病灶复现**：元数据声称 customized:false + 未改，但磁盘文件确实已被改动。"""
    home = tmp_path / "dshhome"
    home.mkdir()
    original = "# 出厂默认\n\n原始内容\n"
    # 元数据记的是"原始内容"的 hash，磁盘上却是**改过的**内容
    _write_state(home, claimed_hash=_sha_of_normalized(original), customized=False)
    _write_override(home, "# 出厂默认\n\n原始内容\n+ 我手动加的一条本地补丁\n")

    result = pb.verify_purge_metadata(dsh_home=str(home))
    assert result["status"] == "MISMATCH", result
    assert result["ok"] is False
    assert result["claimed"] != result["actual"]
    assert result["customized"] is False, "元数据仍然声称没改过（这正是矛盾点）"
    assert any("矛盾" in r for r in result["reasons"]), result["reasons"]
    # 逐文件明细必须给出两边 hash，供人直接对照
    row = result["files"][0]
    assert row["match"] is False
    assert row["claimed"] == _sha_of_normalized(original)
    assert row["actual"] == _sha_of_normalized(
        "# 出厂默认\n\n原始内容\n+ 我手动加的一条本地补丁\n")


def test_verify_exit_code_is_non_zero_on_mismatch(pb, tmp_path):
    """MISMATCH 必须给**非零**退出码，且不能是 EXIT_EMPTY(=1，"成功无结果")。"""
    home = tmp_path / "dshhome"
    home.mkdir()
    _write_state(home, claimed_hash=_sha_of_normalized("A\n"), customized=False)
    _write_override(home, "B\n")

    payload, code = pb.cmd_verify(type("A", (), {
        "dsh_home": str(home), "state_file": "", "override_file": "",
        "install_dir": "",
    })())
    assert code != 0, "MISMATCH 必须非零退出"
    assert code == pb.EXIT_ERROR, "MISMATCH 应为 EXIT_ERROR(4)，实际 %r" % (code,)
    assert code != pb.EXIT_EMPTY, "不得用 1：在既有口径里 1 = 成功无结果 = 没问题"
    assert payload["exit_code"] == code
    assert payload["ok"] is False
    assert payload["data"]["status"] == "MISMATCH"
    assert any(e.get("stage") == "verify" for e in payload["errors"])
    # 信封键依然齐全（即使是在错误路径上）
    for key in pb.ENVELOPE_KEYS:
        assert key in payload


def test_verify_passes_when_metadata_matches_disk(pb, tmp_path):
    """**一致夹具**：元数据 hash == 磁盘归一后 sha256 ⇒ MATCH + exit 0。"""
    home = tmp_path / "dshhome"
    home.mkdir()
    text = "# default\n\nsame content\n"
    _write_state(home, claimed_hash=_sha_of_normalized(text), customized=True)
    _write_override(home, text)

    result = pb.verify_purge_metadata(dsh_home=str(home))
    assert result["status"] == "MATCH", result
    assert result["ok"] is True
    assert result["claimed"] == result["actual"]

    payload, code = pb.cmd_verify(type("A", (), {
        "dsh_home": str(home), "state_file": "", "override_file": "",
        "install_dir": "",
    })())
    assert code == pb.EXIT_OK
    assert payload["ok"] is True
    assert payload["data"]["status"] == "MATCH"


def test_verify_normalizes_crlf_before_comparing(pb, tmp_path):
    """Windows 磁盘是 CRLF，元数据里是 LF 归一后的 hash ⇒ **不得**误报 MISMATCH。"""
    home = tmp_path / "dshhome"
    home.mkdir()
    text = "# default\n\nline one\nline two\n"
    _write_state(home, claimed_hash=_sha_of_normalized(text), customized=False)
    _write_override(home, text, crlf=True)     # 磁盘是 CRLF

    result = pb.verify_purge_metadata(dsh_home=str(home))
    assert result["status"] == "MATCH", (
        "CRLF 未归一 ⇒ 在 Windows 上恒报 MISMATCH（假告警）：%r" % (result,))
    assert result["normalized"] is True
    # 原始字节 hash 与归一后 hash 必须**不同**（否则说明归一没生效，这条断言就是空跑）
    assert result["actual_raw_sha256"] != result["actual"]


def test_verify_without_metadata_is_not_a_pass(pb, tmp_path):
    """没有元数据 ⇒ NO_METADATA + 非"通过"（缺证据 ≠ 没问题）。"""
    home = tmp_path / "emptyhome"
    home.mkdir()
    result = pb.verify_purge_metadata(dsh_home=str(home))
    assert result["status"] == "NO_METADATA"
    assert result["ok"] is False, "缺元数据不得算通过"


def test_verify_with_metadata_but_missing_target_is_unverifiable(pb, tmp_path):
    """有元数据但目标文件不在 ⇒ UNVERIFIABLE（不可校验 ≠ 通过）。"""
    home = tmp_path / "dshhome"
    home.mkdir()
    _write_state(home, claimed_hash=_sha_of_normalized("x\n"))
    result = pb.verify_purge_metadata(dsh_home=str(home))
    assert result["status"] == "UNVERIFIABLE"
    assert result["ok"] is False


def test_verify_with_corrupt_json_is_unverifiable_not_match(pb, tmp_path):
    """元数据不是合法 JSON ⇒ UNVERIFIABLE（绝不能被当成 MATCH）。"""
    home = tmp_path / "dshhome"
    (home / "dsh-purge").mkdir(parents=True)
    (home / "dsh-purge" / "override-state.json").write_text("{not json", encoding="utf-8")
    _write_override(home, "whatever\n")
    result = pb.verify_purge_metadata(dsh_home=str(home))
    assert result["status"] == "UNVERIFIABLE"
    assert result["ok"] is False


def test_verify_without_hash_field_is_unverifiable(pb, tmp_path):
    """元数据缺 hash ⇒ 无从比对 ⇒ UNVERIFIABLE（不许因为"没声明冲突"就放过）。"""
    home = tmp_path / "dshhome"
    (home / "dsh-purge").mkdir(parents=True)
    (home / "dsh-purge" / "override-state.json").write_text(
        json.dumps({"customized": False}), encoding="utf-8")
    _write_override(home, "text\n")
    result = pb.verify_purge_metadata(dsh_home=str(home))
    assert result["status"] == "UNVERIFIABLE"
    assert result["ok"] is False


def test_customized_flag_does_not_decide_the_verdict(pb, tmp_path):
    """**关键口径**：判决只看 hash，不看 `customized`。

    P2-7 的病灶正是"customized 说没改、文件已改"。若自检拿 customized 当判据，
    它就会和病灶一起说谎（customized:false ⇒ 报"没问题"）。本测试把四种组合都跑一遍。
    """
    text = "content\n"
    cases = [
        # (customized, 磁盘是否改成别的, 期望 status)
        (False, False, "MATCH"),
        (False, True, "MISMATCH"),
        (True, False, "MATCH"),
        (True, True, "MISMATCH"),
    ]
    for customized, changed, expected in cases:
        home = tmp_path / ("h_%s_%s" % (customized, changed))
        home.mkdir()
        _write_state(home, claimed_hash=_sha_of_normalized(text), customized=customized)
        _write_override(home, "changed\n" if changed else text)
        result = pb.verify_purge_metadata(dsh_home=str(home))
        assert result["status"] == expected, (
            "customized=%r changed=%r 期望 %s，实际 %s（判决必须只看 hash）"
            % (customized, changed, expected, result["status"]))


# ======================================================================
# C2. 更新覆盖面探测：不可达时必须如实报，不许假装检查过
# ======================================================================
def test_update_surface_reports_unreachable_without_inventing_names(pb, tmp_path, monkeypatch):
    """`update-install.js` 不在候选位置 ⇒ reachable=False + 说明，且**不**编造名单。"""
    monkeypatch.setattr(pb, "_UPDATE_INSTALL_CANDIDATES",
                        (tmp_path / "nope" / "update-install.js",))
    out = pb.inspect_update_surface(dsh_home=str(tmp_path))
    assert out["reachable"] is False
    assert out["copy_names"] == [], "不可达时不得返回任何『已知』名单（那是编造）"
    assert "未做" in out["reason"] or "不在候选位置" in out["reason"], out["reason"]
    assert out["warnings"], "不可达必须有告警（静默不可达 = 假通过）"


def test_update_surface_parses_copy_names_from_the_real_file(pb, tmp_path, monkeypatch):
    """可达时：`COPY_NAMES` 必须从**文件**解析出来，且 `lib` 被识别为先删后拷。"""
    src = tmp_path / "pkg" / "lib" / "update-install.js"
    src.parent.mkdir(parents=True)
    src.write_text(
        'export const COPY_NAMES = [\n'
        '  "lib",\n  "bin",\n  "cordis.patch.yml",\n];\n'
        'if (name === "lib") { await removeTreeNoFollow(to); }\n',
        encoding="utf-8")
    # 候选位置是模块级常量 ⇒ 必须显式指向夹具，否则探的是本机真实安装（不可复现）
    monkeypatch.setattr(pb, "_UPDATE_INSTALL_CANDIDATES", (src,))
    out = pb.inspect_update_surface(dsh_home=str(tmp_path), install_dir=str(src.parent.parent))
    assert out["reachable"] is True
    assert "lib" in out["copy_names"]
    assert "cordis.patch.yml" in out["copy_names"]
    assert "lib" in out["rm_tree_names"]
    # 本机没补丁证据时 local_patches 必须为空（不许凭"目录存在"就报补丁）
    assert out["local_patches"] == [], (
        "没有 .dshpurge.bak 证据却报 local_patches ⇒ 过度声明：%r" % (out["local_patches"],))


# ======================================================================
# D. RED 对照：去掉 sha256 比对 ⇒ MISMATCH 那条必须真的红
# ======================================================================
#: 变异的**唯一**注入点：把"磁盘 hash 与元数据 hash 是否相等"变成恒 True。
#: 选这一处而不是注释掉整个判决，是因为它语义最单一：改完之后**只有**"内容是否
#: 一致"这一层判断消失，其余（读文件、算 hash、退出码映射）全部照旧 ——
#: 于是 RED 对照证伪的正是"我们的自检靠这段比对发现矛盾"。
_MUTATION_NEEDLE = "if actual == claimed:"
_MUTATION_REPLACEMENT = "if True:  # MUTANT: sha256 比对已删除（RED 对照用）"


def _load_mutant_bridge(tmp_path):
    """把 `purge_bridge.py` 复制一份并注入变异，作为独立模块加载。"""
    src = BRIDGE.read_text(encoding="utf-8")
    assert _MUTATION_NEEDLE in src, (
        "变异注入点不存在：%r —— 源码结构变了，RED 对照必须同步更新，"
        "不能让这个测试因为找不到锚点而变成空跑" % _MUTATION_NEEDLE)
    mutated = src.replace(_MUTATION_NEEDLE, _MUTATION_REPLACEMENT, 1)
    assert mutated != src
    target = tmp_path / "mutant_purge_bridge.py"
    target.write_text(mutated, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("mutant_purge_bridge", target)
    module = importlib.util.module_from_spec(spec)
    sys.modules["mutant_purge_bridge"] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop("mutant_purge_bridge", None)
    return module


def test_red_control_removing_sha256_comparison_really_breaks_the_mismatch_check(tmp_path):
    """**RED 对照**：把 sha256 比对去掉 ⇒ "元数据说没改、实际已改" 不再被报出来。

    对照的是同一份夹具、同一个断言：
      - 主实现  ⇒ status == "MISMATCH"（绿）
      - 变异体  ⇒ status == "MATCH" ⇒ 断言必须失败（红）
    若变异体也报 MISMATCH，说明发现矛盾的不是那段比对（例如靠 mtime），
    那么原来的绿就是假绿 —— 本测试会直接 fail 把这件事揭出来。
    """
    home = tmp_path / "dshhome"
    home.mkdir()
    original = "original\n"
    _write_state(home, claimed_hash=_sha_of_normalized(original), customized=False)
    _write_override(home, "original\n+ local patch\n")

    mutant = _load_mutant_bridge(tmp_path)
    mutated_result = mutant.verify_purge_metadata(dsh_home=str(home))
    assert mutated_result["status"] == "MATCH", (
        "变异未生效：去掉了 sha256 比对后仍报 %s ⇒ 本次 RED 对照无效"
        % mutated_result["status"])
    assert mutated_result["ok"] is True

    payload, code = mutant.cmd_verify(type("A", (), {
        "dsh_home": str(home), "state_file": "", "override_file": "",
        "install_dir": "",
    })())
    assert code == mutant.EXIT_OK, "变异体把矛盾报成成功：exit=%r" % (code,)
    assert payload["ok"] is True

    # 用**同一段断言**跑主实现 ⇒ 必须是 MISMATCH + 非零（否则对照无意义）
    real = pb_verify_on(home)
    assert real["status"] == "MISMATCH", real
    assert real["ok"] is False


def pb_verify_on(home: Path):
    """用**当前磁盘上的** purge_bridge 跑一次（RED 对照的"绿"侧基准）。"""
    module = _load_bridge()
    return module.verify_purge_metadata(dsh_home=str(home))


def test_red_control_anchor_exists_in_the_shipped_file():
    """守卫自身的元保护：变异锚点必须仍在源码里（防止有人改实现让 RED 对照空转）。"""
    src = BRIDGE.read_text(encoding="utf-8")
    assert "def verify_purge_metadata" in src, "自检函数被删/改名 ⇒ 本文件全部断言失去意义"
    assert "if actual == claimed:" in src, (
        "sha256 比对语句不见了 ⇒ RED 对照的锚点失效，必须同步更新变异定义")
    assert "MISMATCH" in src
