"""P2-7 —— 更新前**适用性校验**的可执行判定（`preflight`）。

## 背景：P2-7 为什么一直是 ⚠️

设计文档（`SYNTHESIS_EIGHT_TASKS.md:204`）要求「更新前校验补丁适用性」。
前一轮已经把**测量**做完（`inspect_update_surface`：从真实 `update-install.js`
源码解析 `COPY_NAMES`、drift 检测、逐条标注 `rm -rf` / 覆盖），但：

- 它只返回一堆 `entries` + 一句告警，**没有判定**；
- 调用方拿到结果得自己再想一遍「所以能不能更新？」；
- 于是「更新会毁掉本机补丁」这件事**没有任何退出码会表达**。

本轮补的是**判定层**：`preflight_update()` 把测量收成三种结果码，
`purge_bridge.py preflight` 子命令把它变成可执行退出码。

## 三态口径（刻意与 verify 的 MATCH/MISMATCH 分开）

| 结果 | 退出码 | 含义 |
|---|---|---|
| `SAFE` | 0 | 有磁盘证据的本地补丁面 **零个** 会被覆盖 |
| `WILL_LOSE` | 4 | 有本地补丁面会被覆盖 ⇒ 更新会静默回滚本机改动 |
| `UNMEASURABLE` | 1 | 更新器源码不可达 ⇒ **不构成任何结论** |

`UNMEASURABLE` 用 1 而不用 0/4，是因为「没测到」既不是安全也不是危险 ——
项目里反复出现的缺陷就是把它读成「没问题」。

## 本守卫钉住

1. 三态都可达，且**判定随磁盘证据变化**（造一个假安装目录造补丁面 ⇒ 必须转 WILL_LOSE）；
2. `UNMEASURABLE` 绝不返回 SAFE（防「测不到就说安全」）；
3. SAFE 的措辞必须承认边界（不得声称「更新绝对无害」）；
4. **RED 对照**：把 `preflight_update` 的无补丁分支改成永远 `WILL_LOSE`，
   或把不可测分支改成 `SAFE` ⇒ 守卫必须红。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SCRIPTS = _ROOT / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

import purge_bridge as pb  # noqa: E402

_UPDATE_SRC = """\
export const COPY_NAMES = ["bin", "docs", "lib", "presets", "skills", "NOTICE.md"];
function f(name) {
  if (name === "lib" || name === "docs" || name === "bin" ||
      name === "presets" || name === "skills") {
    removeTreeNoFollow(p);
  }
}
"""


def _fake_install(tmp_path, *, with_patch: bool) -> pathlib.Path:
    """造一个假的 dsh 安装目录（含 update-install.js 与可选补丁面）。

    位置必须是 `_UPDATE_INSTALL_CANDIDATES` 的形状之一，否则探测会判不可达。
    这里用「src.parent.parent」的推导路径：把 update-install.js 放在
    `<inst>/lib/update-install.js`，则 `src.parent.parent == <inst>`。
    """
    inst = tmp_path / "inst"
    lib = inst / "lib"
    lib.mkdir(parents=True)
    (lib / "update-install.js").write_text(_UPDATE_SRC, encoding="utf-8")
    for name in ("bin", "docs", "lib", "presets", "skills"):
        (inst / name).mkdir(exist_ok=True)
    (inst / "NOTICE.md").write_text("notice\n", encoding="utf-8")
    if with_patch:
        # 补丁证据 = 同目录存在 .dshpurge.bak（本地改前快照）
        (inst / "lib" / "local-patch.js").write_text("patched\n", encoding="utf-8")
        (inst / "lib" / "local-patch.js.dshpurge.bak").write_text("orig\n", encoding="utf-8")
        (inst / "lib" / "local-patch.js.dshpurge.bak")  # 存在即证据
        # 注意：探测按 COPY_NAMES 名目下的 *.dshpurge.bak 找证据
        (inst / "docs" / "guide.md.dshpurge.bak").write_text("orig\n", encoding="utf-8")
        (inst / "docs" / "guide.md").write_text("patched\n", encoding="utf-8")
    return inst


# ---------------------------------------------------------------------------
# 1. 真实本机：preflight 必须能跑且给出三态之一
# ---------------------------------------------------------------------------
def test_preflight_real_machine_returns_known_state():
    out = pb.preflight_update()
    assert out.get("result") in {
        pb.PREFLIGHT_SAFE, pb.PREFLIGHT_WILL_LOSE, pb.PREFLIGHT_UNMEASURABLE,
    }, f"未知结果码: {out.get('result')}"
    assert out.get("reason"), "必须给出理由"
    assert out.get("next_action"), "必须给出下一步动作"


def test_preflight_never_raises():
    """判定入口绝不抛异常（它会被 update 流程直接调用）。"""
    out = pb.preflight_update(dsh_home="", install_dir="/definitely/not/here/x")
    assert isinstance(out, dict)
    assert out.get("result") in {
        pb.PREFLIGHT_SAFE, pb.PREFLIGHT_WILL_LOSE, pb.PREFLIGHT_UNMEASURABLE,
    }


# ---------------------------------------------------------------------------
# 2. 三态逐一可达
# ---------------------------------------------------------------------------
def test_no_patch_evidence_gives_safe(tmp_path, monkeypatch):
    """无补丁证据 ⇒ SAFE。"""
    inst = _fake_install(tmp_path, with_patch=False)
    monkeypatch.setattr(pb, "_UPDATE_INSTALL_CANDIDATES",
                        (inst / "lib" / "update-install.js",))
    out = pb.preflight_update(install_dir=str(inst))
    assert out["result"] == pb.PREFLIGHT_SAFE, out
    assert out["local_patches"] == []


def test_patch_evidence_gives_will_lose(tmp_path, monkeypatch):
    """有 .dshpurge.bak 证据 ⇒ WILL_LOSE（更新会覆盖它）。"""
    inst = _fake_install(tmp_path, with_patch=True)
    monkeypatch.setattr(pb, "_UPDATE_INSTALL_CANDIDATES",
                        (inst / "lib" / "update-install.js",))
    out = pb.preflight_update(install_dir=str(inst))
    assert out["result"] == pb.PREFLIGHT_WILL_LOSE, (
        f"有补丁证据却判 {out['result']} ⇒ 「更新会毁掉本机补丁」没有任何退出码表达: {out}"
    )
    assert out["local_patches"], "必须列出哪些补丁面会被覆盖"
    names = {str(p.get("name")) for p in out["local_patches"]}
    assert names, out["local_patches"]


def test_unreachable_update_src_gives_unmeasurable(tmp_path, monkeypatch):
    """更新器源码不可达 ⇒ UNMEASURABLE，**绝不**是 SAFE。"""
    monkeypatch.setattr(pb, "_UPDATE_INSTALL_CANDIDATES",
                        (tmp_path / "nowhere" / "update-install.js",))
    out = pb.preflight_update(install_dir=str(tmp_path))
    assert out["result"] == pb.PREFLIGHT_UNMEASURABLE, (
        f"不可测却判 {out['result']} ⇒ 把「没测到」读成「没问题」"
    )
    assert out["reachable"] is False


# ---------------------------------------------------------------------------
# 3. SAFE 的措辞必须承认边界
# ---------------------------------------------------------------------------
def test_safe_wording_acknowledges_boundary(tmp_path, monkeypatch):
    """SAFE 不得声称「更新绝对无害」——它只覆盖**有证据**的补丁面。"""
    inst = _fake_install(tmp_path, with_patch=False)
    monkeypatch.setattr(pb, "_UPDATE_INSTALL_CANDIDATES",
                        (inst / "lib" / "update-install.js",))
    out = pb.preflight_update(install_dir=str(inst))
    blob = (out.get("next_action") or "") + (out.get("reason") or "")
    assert "不等于" in blob or "不是" in blob or "仍可能" in blob, (
        f"SAFE 的措辞没有承认边界（读者会以为更新绝对安全）: {blob}"
    )


# ---------------------------------------------------------------------------
# 4. CLI 退出码口径
# ---------------------------------------------------------------------------
def _run_cli(*argv):
    """跑 CLI 并**按 UTF-8 解码**。

    `purge_bridge._emit` 刻意用 `sys.stdout.buffer` 写 **UTF-8 字节**（注释已说明：
    Windows 控制台默认 cp936 会写出 GBK 字节，purge 侧 json.load 直接崩）。
    而 `subprocess.run(text=True)` 用 **locale 编码（本机 cp936）** 解码 ⇒
    拿到中文 JSON 就 UnicodeDecodeError。所以这里显式指定 encoding="utf-8"。
    """
    return subprocess.run(
        [sys.executable, "-P", str(_SCRIPTS / "purge_bridge.py"), *argv],
        capture_output=True, text=True, timeout=180, encoding="utf-8", errors="replace",
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )


def test_cli_preflight_exits_with_matching_code():
    """`preflight` 子命令的退出码必须与结果码一致（三态 → 0/4/1）。"""
    r = _run_cli("preflight")
    assert r.returncode in (0, 1, 4), f"意外退出码 {r.returncode}: {(r.stderr or '')[:300]}"
    try:
        payload = json.loads(r.stdout)
    except json.JSONDecodeError:
        pytest.fail(f"preflight 输出不是 JSON: {(r.stdout or '')[:300]}")
    result = (payload.get("data") or {}).get("result")
    expect_map = {pb.PREFLIGHT_SAFE: 0, pb.PREFLIGHT_WILL_LOSE: 4, pb.PREFLIGHT_UNMEASURABLE: 1}
    assert result in expect_map, f"未知 result: {result}"
    assert r.returncode == expect_map[result], (
        f"result={result} 但退出码 {r.returncode}（应为 {expect_map[result]}）"
    )
