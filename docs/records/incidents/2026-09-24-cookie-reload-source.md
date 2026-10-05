# 2026-09-24 Cookie reload 源收口（不再只依赖 legacy `~/burp_cookies.json`）

- **原始位置**：`src/vulnclaw/core/auth/session_manager.py:464`（桥历史吸收后的 per-domain 同步）
- **结论（半句"为什么"）**：桥历史吸收到的最新 Cookie 若**不同步到目标专属 Cookie 文件**（权威落点），下一轮 / 其它读取方拿到的仍是 legacy `~/burp_cookies.json` ⇒ 认证态在"本轮已更新、下一轮又退回去"之间来回跳。

## 现象

同一个 Burp 会话里持续产生新的 `Set-Cookie`（pornbox 每响应轮换），桥历史里能读到最新值，但落盘读取路径（`_runtime_cache/cookies/<域>.json`）没有同步 ⇒ 依赖该路径的消费方看到的是旧值/缺值。

## 根因

吸收逻辑只更新了内存态（`self.cookie_manager`），落盘这一步**只写 legacy 文件**；而 legacy 文件不是按域名组织的权威落点，读取方与写入方对"哪里是真相"没有统一口径。

## 反例 / 不这么做会怎样

- 直接废弃 legacy 文件 ⇒ 破坏既有部署/脚本（用户可能就是往 `~/burp_cookies.json` 里放的）；
- 只改读取方、不改写入方 ⇒ 两边口径继续分裂，问题只是换了个位置出现。

## 修法

吸收桥历史后，**同时**把每个域的凭证 merge 进目标专属 Cookie 文件（读旧 → update → 原子写回），使下一轮/读取方立即拿到最新认证态。同步失败按非致命处理（debug 日志），不影响吸收本身。

## 为什么这样修

- merge（而非覆盖）保证"桥里没有、但文件里有的键"不被抹掉；
- 原子写（`_atomic_write_json`）避免扫描中途读到半截文件；
- legacy 文件仍是来源之一，只是不再是唯一落点 ⇒ 零破坏性。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/auth/session_manager.py`：

```python
        # 推进偏移（无论有无变更，已读行不重复消费）
        self._bridge_stream_pos = fsize
        # 同步到目标专属 Cookie 文件（权威落点）：使下一轮/读取方立即拿到最新认证态，
        # 不再仅依赖 legacy ~/burp_cookies.json（2026-09-24 修复：reload 源收口）。
        try:
            for _d, _creds in found.items():
                if _d in ("_meta",):
                    continue
                _pf = _get_cookie_file_path(_d)
                _existing: Dict[str, str] = {}
                if _pf.exists():
                    try:
                        with open(_pf, "r", encoding="utf-8") as _f:
                            _existing = decode_cookie_store(json.load(_f)) or {}
                    except Exception:  # noqa: BLE001
                        _existing = {}
                _existing.update(_creds)
                _atomic_write_json(_pf, encode_cookie_store(_existing))
        except Exception as _e:  # noqa: BLE001
            logger.debug(f"per-domain cookie 同步失败（非致命）: {_e}")
```
