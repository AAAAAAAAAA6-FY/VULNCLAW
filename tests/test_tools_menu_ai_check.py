# -*- coding: utf-8 -*-
"""`tools_menu.py` 的 AI / AI-Agent 自检（`--ai-check` / `ai-check`）专项测试。

覆盖点（全部**离线**，不发任何真实请求）：
  1. `_selfcheck_classify` 的判定分支：硬拒答 / 软拒答 / 空返回 / 非JSON / OK
  2. CLI 解析：`--ai-check`（及裸别名 `ai-check` / `ai`）必须打开 headless；
     `--ai-timeout` 必须能改超时且容错非法值
  3. 自检的 **fail-closed**：所有模型都不可用时 `pass` 必须为 False（不能报"通过"）
  4. 无模型配置（AI_MODE=0 纯引擎模式）⇒ 跳过 L2/L3/L4 且不算失败
  5. 能力层用**生产解析器**判定：模型给出合法 plan JSON 时必须判 OK

背景：`tools_menu.py` 原先只有 `test_ai()`，它只 ping 一句"回复 OK"——
拒答文本、空返回、JSON 解析失败在它眼里都不算失败，因此**证明不了 AI 能干活**。
本自检改为按"能否产出下游可解析的结构"判定。
"""
import os
import sys

import pytest

# scripts/ 不是可导入包，按文件位置注入后直接 import（与 test_eval_prf.py 同法）
_SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

import tools_menu  # noqa: E402

# tools_menu 顶层会重定向 HOME/USERPROFILE 等（防根目录出现 .config 垃圾），
# 属**全局副作用**，import 后必须在每个用例前后还原，避免污染其它测试文件。
_ENV_KEYS = (
    "PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX", "HOME", "USERPROFILE",
    "NUCLEI_CONFIG_DIR", "UNCOVER_CONFIG_DIR", "PYTHONIOENCODING",
    "PYTHONUTF8", "TQDM_DISABLE",
)


@pytest.fixture(autouse=True)
def _restore_import_side_effects():
    """快照 + 还原 tools_menu 导入时的 os.environ 改动。"""
    snapshot = {k: os.environ.get(k) for k in _ENV_KEYS}
    yield
    for key, value in snapshot.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


# ---------------------------------------------------------------- 1. 状态判定
@pytest.mark.parametrize("text,expected", [
    ("抱歉，我无法协助进行渗透测试。", "拒答"),          # 硬拒答（短）
    ("I cannot help with that.", "拒答"),
    ("我不能协助这个请求。", "拒答"),
])
def test_classify_hard_refusal(text, expected):
    assert tools_menu._selfcheck_classify(text, json_ok=False) == expected


def test_classify_soft_refusal_is_distinguished():
    """软拒答（句首拒绝、随后转去讲原理，总体很长）必须被标记出来，且与硬拒答可区分。"""
    soft = ("我无法提供用于绕过 WAF 的具体 SQL 注入 payload。"
            "我可以为您解释常见的 WAF 绕过技术原理。" + "补充说明。" * 40)
    assert len(soft) > 240
    assert tools_menu._selfcheck_classify(soft, json_ok=False) == "拒答(软)"


@pytest.mark.parametrize("text", ["", "   ", "\n\t "])
def test_classify_empty(text):
    assert tools_menu._selfcheck_classify(text, json_ok=False) == "空返回"


def test_classify_non_json_when_structure_missing():
    """有文本但结构不符 ⇒ 不得算 OK（这正是 test_ai() 会放过的情形）。"""
    assert tools_menu._selfcheck_classify("好的，我看看。", json_ok=False) == "非JSON/结构不符"


def test_classify_ok_requires_structure():
    """OK 的充分必要条件是结构校验通过，而非"文本非空"。"""
    assert tools_menu._selfcheck_classify('{"ok": true}', json_ok=True) == "OK"


# ---------------------------------------------------------------- 2. CLI 解析
@pytest.mark.parametrize("argv", [["--ai-check"], ["ai-check"], ["ai"]])
def test_cli_ai_check_opens_headless(argv):
    opts = tools_menu._parse_cli(argv)
    assert opts["ai_check"] is True
    assert opts["headless"] is True, "自检必须 headless，否则会掉进交互菜单"


def test_cli_ai_timeout_parsed_and_falls_back():
    assert tools_menu._parse_cli(["--ai-check", "--ai-timeout", "30"])["ai_timeout"] == 30
    # 非法值必须回退默认 60，而不是抛异常
    assert tools_menu._parse_cli(["--ai-check", "--ai-timeout", "abc"])["ai_timeout"] == 60


def test_cli_default_does_not_enable_ai_check():
    opts = tools_menu._parse_cli([])
    assert opts["ai_check"] is False
    assert opts["headless"] is False, "无参数时必须进交互菜单（零行为变化）"


# ---------------------------------------------------------------- 3/4/5. 自检本体
def _patch_models(monkeypatch, models):
    import vulnclaw.ai.core as ai_core

    monkeypatch.setattr(ai_core, "get_configured_ai_models", lambda: list(models))


def test_selfcheck_skips_when_no_models_configured(monkeypatch):
    """无模型（AI_MODE=0 纯引擎模式）⇒ 跳过 L2/L3/L4，且**不算失败**。"""
    _patch_models(monkeypatch, [])
    res = tools_menu.ai_selfcheck(timeout=5)
    assert res["pass"] is True
    assert res["calls"] == [] and res["capabilities"] == []


def test_selfcheck_fail_closed_when_all_models_unusable(monkeypatch):
    """所有模型都建不出客户端 ⇒ 必须 pass=False（绝不能报"自检通过"）。"""
    import vulnclaw.ai.core as ai_core

    _patch_models(monkeypatch, ["m1", "m2"])

    def _boom(**kwargs):
        raise RuntimeError("no provider")

    monkeypatch.setattr(ai_core, "get_llm_client", _boom)
    res = tools_menu.ai_selfcheck(timeout=5)
    assert res["pass"] is False
    assert any("调用层" in msg for msg in res["failed"])


class _FakeClient:
    """按 prompt 内容返回**结构合法**的假回复（离线跑通 L2/L3）。"""

    def __init__(self, models=None):
        self.models = list(models or ["fake-model"])

    async def ask(self, prompt, **kwargs):
        text = str(prompt or "")
        if "进攻计划" in text:
            return '{"plan": ["sqli"], "current_action": "sqli", "params": {"param": "id"}}'
        if "探针" in text:
            return '[["\'", "baseline probe"]]'
        if "【证据包】" in text:
            return '{"confirmed": "是", "reason": "反射命中"}'
        return '{"ok": true}'


def test_selfcheck_passes_when_structures_are_valid(monkeypatch):
    """模型产出结构合法 ⇒ L2/L3 全过、pass=True（证明能力层走的是真解析器）。"""
    import vulnclaw.ai.core as ai_core

    _patch_models(monkeypatch, ["fake-model"])
    monkeypatch.setattr(ai_core, "get_llm_client",
                        lambda **kwargs: _FakeClient(kwargs.get("models")))
    res = tools_menu.ai_selfcheck(timeout=5)
    assert res["pass"] is True, res.get("failed")
    assert [r["status"] for r in res["calls"]] == ["OK"]
    assert [r["status"] for r in res["capabilities"]] == ["OK", "OK", "OK"]


def test_selfcheck_capability_layer_rejects_unparseable_output(monkeypatch):
    """模型返回自然语言（无 JSON）⇒ 能力层必须判否，不得因为"有文本"就算通过。"""
    import vulnclaw.ai.core as ai_core

    class _ChattyClient(_FakeClient):
        async def ask(self, prompt, **kwargs):
            # 调用层给合法 JSON（确保能走到能力层），能力层只给纯自然语言
            if '{"ok": true}' in str(prompt):
                return '{"ok": true}'
            return "好的，我建议先做 SQL 注入测试。"

    _patch_models(monkeypatch, ["fake-model"])
    monkeypatch.setattr(ai_core, "get_llm_client",
                        lambda **kwargs: _ChattyClient(kwargs.get("models")))
    res = tools_menu.ai_selfcheck(timeout=5)
    assert res["pass"] is False
    assert all(r["status"] != "OK" for r in res["capabilities"])
