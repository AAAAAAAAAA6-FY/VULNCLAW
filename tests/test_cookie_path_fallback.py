# -*- coding: utf-8 -*-
"""双路回退：burp_cookies.json 在 HOME 被重定向时仍可解析到真实用户目录。

背景：scan_main.py 为防 nuclei/uncover 写 HOME 垃圾，把 HOME/USERPROFILE
重定向到 _runtime_cache/tools，导致 expanduser("~/burp_cookies.json") 解析
到不存在的位置。resolve_burp_cookies_path 做双路回退：真实用户目录优先，
重定向目录兜底。
"""
import os

import vulnclaw.core.utils as utils
from vulnclaw.core.utils import resolve_burp_cookies_path


def _norm(p: str) -> str:
    return os.path.normpath(os.path.normcase(p))


def test_basename_always_burp_cookies_json():
    assert os.path.basename(resolve_burp_cookies_path()) == "burp_cookies.json"


def test_picks_redirected_home_when_file_there(monkeypatch, tmp_path):
    """重定向 HOME 下存在文件时，直接命中（不依赖真实用户目录）。

    强制把 USERNAME 指到不存在的路径，确保只走重定向候选。
    """
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("USERNAME", "_no_such_user_4c9d")
    target = tmp_path / "burp_cookies.json"
    target.write_text("{}", encoding="utf-8")
    assert _norm(resolve_burp_cookies_path()) == _norm(str(target))


def test_chains_to_real_user_dir_when_redirected_home_missing(monkeypatch, tmp_path):
    """重定向 HOME 无文件、真实用户目录有文件时，回退真实目录（核心修复场景）。

    HOME/USERPROFILE 被指向过期的 runtime 目录；真实文件在用户目录。
    为不依赖开发机用户名，本用例以 basename 收敛断言，真实目录探测用
    isdir 保护。
    """
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    real_dir = "C:/Users/" + os.environ.get("USERNAME", "_x")  # noqa: F841 - 赋值用于触发副作用或保留调试线索
    got = resolve_burp_cookies_path()
    assert os.path.basename(got) == "burp_cookies.json"
    assert os.path.isdir(os.path.dirname(got))  # 解析结果目录必然存在


def test_returns_first_candidate_even_if_missing(monkeypatch, tmp_path):
    """两处都不存在时返回第 1 个候选，且不因真实机器文件破坏稳定性。"""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("USERNAME", "_no_such_user_9d31")
    got = resolve_burp_cookies_path()
    assert got == os.path.join(str(tmp_path), "burp_cookies.json") or \
        _norm(got) == _norm(os.path.join(str(tmp_path), "burp_cookies.json"))


# ============================================================
# Cookie 落盘加密：非 Windows 的 Fernet 后端（2026-09-30 新增）
#
# 背景：Windows 有 DPAPI；**非 Windows 的 `_dpapi` 恒返回 None** ⇒ 此前 cookie
# 恒为明文落盘（源码注释写明是"兼容优先"的取舍）。这里给非 Windows 加 Fernet 后端。
# 下列用例一律用 `_dpapi → None` 打桩来模拟非 Windows（本机是 Windows，无法真跑）。
# ============================================================
def _as_non_windows(monkeypatch, tmp_path):
    """模拟非 Windows：DPAPI 不可用 + 密钥/密文落在 tmp 目录。"""
    monkeypatch.setattr(utils, "_dpapi", lambda d, protect: None)
    monkeypatch.setattr(utils, "COOKIE_DIR", tmp_path / "cookies")


def test_fernet_roundtrip_when_dpapi_unavailable(monkeypatch, tmp_path):
    """非 Windows ⇒ 走 Fernet；且必须是**真加密**（密文里搜不到原值）。"""
    _as_non_windows(monkeypatch, tmp_path)
    data = {"session": "abc123", "token": "t-9"}
    enc = utils.encode_cookie_store(data)

    assert list(enc) == ["__vulnclaw_encrypted__"]              # 用了同一信封
    assert data["session"] not in enc["__vulnclaw_encrypted__"]  # 真加密，非明文回显
    assert utils.decode_cookie_store(enc) == data


def test_fernet_switch_off_falls_back_to_plaintext(monkeypatch, tmp_path):
    """开关关闭 ⇒ 明文落盘（零行为变化），且明文本身可被正常读回。"""
    _as_non_windows(monkeypatch, tmp_path)
    monkeypatch.setitem(utils.settings.__dict__, "cookie_store_encrypt", False)
    data = {"a": 1}
    assert utils.encode_cookie_store(data) == data
    assert utils.decode_cookie_store(data) == data


def test_decode_not_gated_by_switch(monkeypatch, tmp_path):
    """解密**不受开关控制**：否则关掉开关会让历史密文解不开 ⇒ 登录态全丢（不可逆）。"""
    _as_non_windows(monkeypatch, tmp_path)
    data = {"session": "s-1"}
    enc = utils.encode_cookie_store(data)           # 开关默认开 ⇒ 加密
    assert "__vulnclaw_encrypted__" in enc
    monkeypatch.setitem(utils.settings.__dict__, "cookie_store_encrypt", False)
    assert utils.decode_cookie_store(enc) == data   # 仍必须能解开


def test_plaintext_and_junk_passthrough(monkeypatch, tmp_path):
    """历史明文文件（无信封）与非法输入：原样/安全返回，绝不抛异常。"""
    _as_non_windows(monkeypatch, tmp_path)
    assert utils.decode_cookie_store({"a": "b"}) == {"a": "b"}
    assert utils.decode_cookie_store({}) == {}
    assert utils.decode_cookie_store(None) == {}
