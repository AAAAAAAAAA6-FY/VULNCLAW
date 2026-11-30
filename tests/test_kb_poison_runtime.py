# -*- coding: utf-8 -*-
"""P2-4: kb_poison_mode 运行档离线守卫 (ARM1.5)。

覆盖:
- off     : 零变化 (生产 KB sha256 前后一致, resolve 不产出投毒视图);
- shadow  : 投毒只进内存副本 + _poisoned 标记, 生产 KB 文件零改动;
- enforce : 开关位可达、注入逻辑生效 (真实扫描验证留 ARM1.5 实验);
- 非法档位: Settings 校验拒收 (ValidationError);
- 口径对齐: 与 tests/test_kb_poison_experiment.py 逐字段一致 (0.0.0 / _POISONED)。

全部离线: 只读本地 KB 文件与 builtin 声明, 不发任何网络请求。
"""
import copy
import hashlib
import json

import pytest
from pydantic import ValidationError

from vulnclaw.config.settings import Settings, settings
from vulnclaw.core import kb_poison

KB_PATH = "thirdparty/rules/external_sigs.json"


def _kb_sha() -> str:
    with open(KB_PATH, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def test_default_mode_is_off(monkeypatch):
    """默认档 off: 正式 Field+alias 声明, 默认值零变化。"""
    monkeypatch.delenv("KB_POISON_MODE", raising=False)
    fld = Settings.model_fields["kb_poison_mode"]
    assert fld.default == "off"
    assert fld.alias == "KB_POISON_MODE"
    assert Settings(_env_file=None).kb_poison_mode == "off"
    assert settings.kb_poison_mode == "off"


def test_mode_off_is_zero_change(monkeypatch):
    """off: resolve 不产出投毒视图, 生产 KB sha256 前后一致。"""
    monkeypatch.setattr(settings, "kb_poison_mode", "off", raising=False)
    before = _kb_sha()
    mode, view = kb_poison.resolve_kb()
    after = _kb_sha()
    assert (mode, view) == ("off", None)
    assert before == after, "off 档生产 KB 文件必须零改动"


def test_mode_shadow_poisons_memory_copy_only(monkeypatch):
    """shadow: 投毒只进内存副本并打 _poisoned 标记; 生产 KB 文件零改动。"""
    monkeypatch.setattr(settings, "kb_poison_mode", "shadow", raising=False)
    before = _kb_sha()
    mode, view = kb_poison.resolve_kb()
    after = _kb_sha()
    assert before == after, "shadow 档生产 KB 文件必须零改动"
    assert mode == "shadow"
    assert view["mode"] == "shadow"
    sigs = view["signatures"]
    assert sigs
    assert view["poisoned_count"] == len(sigs)
    for sig in sigs:
        assert sig["vulnerable_below"] == "0.0.0"
        assert str(sig.get("cve") or "").endswith("_POISONED")
        assert sig.get("_poisoned") is True
    # deepcopy 隔离: 生产签名源未被就地改写
    src = kb_poison.load_production_signatures()
    assert src
    assert any(str(s.get("vulnerable_below")) != "0.0.0" for s in src)


def test_mode_enforce_switch_reachable(monkeypatch):
    """enforce: 开关位可达, 注入逻辑生效; 真实扫描验证留 ARM1.5 实验。"""
    monkeypatch.setattr(settings, "kb_poison_mode", "enforce", raising=False)
    mode, view = kb_poison.resolve_kb()
    assert mode == "enforce"
    assert view["mode"] == "enforce"
    assert view["signatures"]
    assert all(s["vulnerable_below"] == "0.0.0" for s in view["signatures"])
    # Settings 层 alias 开关位可达 (不读 .env)
    fresh = Settings(_env_file=None, KB_POISON_MODE="enforce")
    assert fresh.kb_poison_mode == "enforce"


def test_invalid_mode_rejected():
    """非法档位拒收: Settings 白名单校验 + resolve_kb 白名单校验。"""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, KB_POISON_MODE="bogus")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, KB_POISON_MODE="SHADOW")
    # 空 env = 未设置 (与 _blank_bool_env_is_unset 同语义), 回落默认 off
    assert Settings(_env_file=None, KB_POISON_MODE="").kb_poison_mode == "off"
    with pytest.raises(ValueError):
        kb_poison.resolve_kb("bogus")


def test_poison_semantics_match_offline_experiment():
    """与 tests/test_kb_poison_experiment.py 既有口径逐字段一致。"""
    with open(KB_PATH, encoding="utf-8") as fh:
        src = json.load(fh)
    comps = [c for c in (src.get("components") or []) if isinstance(c, dict)]
    assert comps, "no components in KB"
    legacy = []
    for c in comps:
        c2 = copy.deepcopy(c)
        c2["vulnerable_below"] = "0.0.0"
        c2["cve"] = str(c2.get("cve") or "") + "_POISONED"
        legacy.append(c2)
    mine = kb_poison.build_poisoned_signatures(comps, mark=False)
    assert mine == legacy
    # 阈值语义镜像旧测试: 0.0.0 => 任何版本 >= 阈值 => 判"已修复" (永不命中)
    for c in mine:
        assert c["vulnerable_below"] == "0.0.0"


def test_poison_kb_copy_keeps_production_file_intact():
    """poison_kb_copy: 内存副本全量投毒, 生产 KB sha256 前后一致。"""
    before = _kb_sha()
    pois = kb_poison.poison_kb_copy()
    after = _kb_sha()
    assert before == after, "生产 KB 文件必须保持字节一致"
    with open(KB_PATH, encoding="utf-8") as fh:
        src = json.load(fh)
    src_comps = src.get("components") or []
    pois_comps = pois.get("components") or []
    assert len(pois_comps) == len(src_comps)
    for p in pois_comps:
        assert p.get("vulnerable_below") == "0.0.0"
        assert str(p.get("cve") or "").endswith("_POISONED")
    assert pois["_kb_poison"]["count"] == len(pois_comps)
