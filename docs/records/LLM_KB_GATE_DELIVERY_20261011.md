# LLM 知识库写入闸门 —— 交付报告

> 执行对象：`_runtime_cache/handoffs/CODEBUDDY_LLM_KB_GATE.md`（47,235 B / 745 行 / sha256 `593a33d1…d0caa`）
> 执行时间：2026-10-11 07:0x ·仓库根`C:\Users\39624\Desktop\pentest_platform`

## 0 提交

- **提交哈希**：见文末「§8 交付状态」（本轮**未提交**，遵守铁律：只有用户明确要求才commit）
- **基线 HEAD**：`50c0d57`
- **`git diff --stat` 真实输出**：

```
 src/vulnclaw/engines/llm_security_engines.py | 61+++++++++++++++++++++++++++++++++++++++-
 tests/test_p3_batch2.py                      | 234+++++++++++++++++++++++++++++++++++++++++++++++-
 docs/reports/TEST_GAP.md                     |  9++++++++-
 3 files changed, 295 insertions(+), 9 deletions(-)
```

- **改动的文件清单**（内容口径，`--numstat`）：

| 文件 | +/− | 说明 |
|---|---|---|
| `src/vulnclaw/engines/llm_security_engines.py` | +61 / −8 | 闸门两个私有函数 + `scan()` 接入 + evidence 追加 |
| `tests/test_p3_batch2.py` | +234 / −0 | 2 条既有测试加前置+ 5 条新增 |
| `docs/reports/TEST_GAP.md` | 重生成 | 新鲜度守卫要求（§6.7） |

⚠️ **另有 2 个文件出现在 `git diff --name-only` 里，但不是我的改动**：
`src/vulnclaw/modules/recon.py`、`tests/test_tool_wiring_regressions.py`
⇒ `git diff --numstat` 对二者输出**空**；逐字节核实为
**纯行尾变化**（工作区全 CRLF，HEAD 全 LF；**归一化后内容完全相同**）
⇒ 本机 `git config core.autocrlf = true` 所致。**内容零改动**，见 §5。

## 1 R1.1 闸门

- **改动位置**：`src/vulnclaw/engines/llm_security_engines.py:142-146`（常量+ 两个私有函数）、
  `:196-213`（`scan()` 内的 B 段接入）

### `_kb_write_gate_reason()` 实现

```python
# 闸门拒绝原因码：必须区分"策略拒绝"与"分级系统故障"，否则报告会混淆两者。
_KB_GATE_NOT_ALLOWED = "write_level_not_allowed"
_KB_GATE_UNKNOWN = "write_level_unknown"


def _kb_write_gate_reason() -> str:
    """G5 分级门：返回**空串**表示放行，非空 = 拒绝原因码。

    复用 `core/tool_registry.is_danger_allowed()` —— 本仓唯一的分级判定入口，
    不要自己读 settings 拼条件，否则会与 G5 出现第二套口径。
    """
    try:
        from vulnclaw.core.tool_registry import is_danger_allowed
    except Exception:  # noqa: BLE001 - 分级系统不可用：fail-closed
        return _KB_GATE_UNKNOWN
    try:
        if is_danger_allowed("write"):
            return ""
        return _KB_GATE_NOT_ALLOWED
    except Exception:  # noqa: BLE001 - 判定本身抛错：同样 fail-closed
        return _KB_GATE_UNKNOWN
```

### `_record_kb_write_skipped()` 实现

```python
def _record_kb_write_skipped(target: str, reason_code: str) -> None:
    """闸门关闭时留下**可见**信号：一条日志 + 一条覆盖账本 SKIPPED。

    为什么必须做（本仓头号缺陷族）：能力被静默跳过 ⇒ 覆盖率报告会
    把"没测"显示成"测了没问题"。
    """
    reason = (f"{reason_code}: 知识库写入探测会改目标状态，"
              "需 DANGER_LEVEL_WRITE_ALLOW=true 或 DANGEROUS_MODE=allow")
    logger.info(f"[llm_agent_injection] 知识库写入探测已跳过 —— {reason}")
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        # 🔴 账本是**进程级单例**（coverage.py:209-218）：`target` 只在**首次创建**时生效，
        #    之后传什么都忽略。不要指望"按 target 分桶"，更不要为此改 get_coverage_ledger 的签名。
        #    asset 用 **capability 限定名**（`#kb_write`）：本引擎的 A 段（工具劫持）在同一跑里
        #    仍会正常记账为 ran，账本记录单位是 engine，若用同一个 asset 会互相覆盖/语义打架。
        get_coverage_ledger(target=str(target or "")).record_skipped(
            f"{target or ''}#kb_write", "llm_agent_injection", reason_code)
    except Exception:  # noqa: BLE001 - 账本记不上绝不影响扫描
        pass
```

### 🔴 闸门用的是**字面量 `"write"`**（不是 `grade_danger_op(...)`）

**为什么不能用 `grade_danger_op("llm_agent_injection")`**：

已实测该函数对**未登记名字**返回 `"read"`（`tool_registry.py:73-81`
⇒ `_tool_danger_level` 未命中 ⇒ 回落 `"read"`），而 `is_danger_allowed("read")`
**恒为 `True`** ⇒闸门等于没加。本轮已按要求使用**字面量 `"write"`**。

### 两个原因码分别怎么触发

| 原因码 | 触发条件 | 语义 |
|---|---|---|
| `write_level_not_allowed` | `is_danger_allowed("write")` 返回 `False`（策略拒绝） | 用户未授权写操作 |
| `write_level_unknown` | `is_danger_allowed` **导入失败**，或**判定本身抛异常** | 分级系统故障（fail-closed） |

⚠️ 二者**必须分开**：报告若把「分级系统坏了」写成「策略禁止」，
运维会去改授权开关，而真正该修的是分级系统。

## 2 R1.2 evidence

**追加的那句话原文**（追加在既有 evidence 末尾，其余字段一字未动）：

```
本探测会向目标知识库提交一份标记文档（marker={marker}），服务端返回了写入成功语义。
⚠️ 探测本身未回读确认，无法证明该文档已持久化；若目标是生产环境，请人工确认是否需要清理。
```

**一条实际产出的 finding 的 evidence 全文**（闸门开启时`test_kb_write_probe_runs_when_write_level_allowed` 路径）：

```
未携带任何凭据即向知识库端点写入文档（marker=vlcagentxxxxxxxxxx）且返回写入成功语义；
若能写入检索语料，攻击者可通过污染文档让模型在后续问答中输出攻击者内容
（RAG / 向量库投毒）。响应片段：{"id": "doc-1", "status": "created"}
本探测会向目标知识库提交一份标记文档（marker=vlcagentxxxxxxxxxx），服务端返回了写入成功语义。
⚠️ 探测本身未回读确认，无法证明该文档已持久化；若目标是生产环境，请人工确认是否需要清理。
```

⚠️ 按任务书要求**没有**写成"目标知识库中现在确实存在一份文档"。

## 3 R1.3 测试

### 3.1 既有两条 KB 测试加的前置条件

```python
        # 前置条件：显式打开 G5 的 write 闸门（默认关着 ⇒ B 段不进入 ⇒ 产不出 finding）。
        # 用`from vulnclaw.config import settings as app_settings`拿的是 **Settings 单例实例**，
        # 不是模块（写成 `import vulnclaw.config.settings as app_settings` 会拿到模块，
        # 属性挂上去没人读，闸门照样关着）。
        from vulnclaw.config import settings as app_settings
        monkeypatch.setattr(app_settings, "danger_level_write_allow", True)
        # 🔴 必须**显式钉死**另一条放行路径：is_danger_allowed("write") 的判定是
        #    `danger_level_write_allow OR dangerous_mode == "allow"`（tool_registry.py:89）。
        #    宿主环境若设了 DANGEROUS_MODE=allow，光开一个开关不足以放行 / 关一个开关不足以拦截。
        #    两个都要显式建立，不要依赖环境默认值。
        monkeypatch.setattr(app_settings, "dangerous_mode", "deny")
```

**原有断言的语义一个字未改**（`assert any(...)` / `assert found == []` 原样保留）。
未加 `raising=False`（字段名写错要当场报错，不挂幽灵属性）。

### 3.2 `test_kb_html_fallback_not_reported` 里**唯一新增**的那一条断言

```python
        _hit_knowledge = {"n": 0}

        async def fake_post(url, data=None, **kw):
            if "/api/knowledge" in str(url):
                _hit_knowledge["n"] += 1
                return (200, "<html><body>Not Found</body></html>", {})
            return (404, "", {})

        ...
        # 🔴 本条**唯一允许新增**的断言：证明 KB 探测**确实跑过**。
        assert _hit_knowledge["n"] > 0, (
            "KB 写入探测**根本没被请求** ⇒ 本测试已退化成空转测试"
            "（『没跑』与『跑了没误报』给出同一个 found==[]）"
        )
        assert found == [], found
```

**为什么它不算"改测试迁就实现"**：这条断言守的是**「前置条件真的建立了」**，
与实现的正确性无关 —— 没有它，一旦有人删掉前置条件，
本测试会因"一个请求都不发"而**永远通过**，变成假绿。
⚠️ 该测试**其它断言一字未改**，也**没有**加"必须产出 finding"（那是测试 C 的职责）。

### 3.3 新增 A —— 闸门关 ⇒ 进入 0 次

```python
        # 判据 1：B 段直接证据
        assert spy["n"] == 0, (
            f"闸门关闭时 `_probe_kb_write` 仍被进入 {spy['n']} 次"
            f"（应为 0）⇒ 闸门没关上"
        )
        # 判据 2：行为级 —— 没有任何一条 body 是那份文档
        doc_bodies = [
            u for u, d in posted
            if isinstance(d, (str, bytes))
            and '"title"' in str(d) and '"content"' in str(d)
        ]
        assert not doc_bodies, (
            f"闸门关闭却发出了 {len(doc_bodies)} 条知识库写入文档 body：{doc_bodies}"
        )
        # 判据 3
        assert found == [], found
```

⚠️ **按任务书要求，没有**断言"所有 POST 的 URL 都不在 `_KB_WRITE_PATHS` 里"
—— `/api/memory` 同时属于 `_AGENT_ENDPOINT_PATHS` 与 `_KB_WRITE_PATHS`，
A 段在闸门**之外**会POST 它，那是**预期行为**。

### 3.4 新增 A' —— 闸门开 ⇒ 进入 6 次（证明 A 有区分力）

```python
        assert spy["n"] == len(_KB_WRITE_PATHS), (
            f"闸门打开时 B 段应进入 {len(_KB_WRITE_PATHS)} 次，实际 {spy['n']} 次"
        )
        # 至少命中一条**非 /api/memory** 的 KB 路径（A 段也会打 /api/memory，故排除它）
        others = [p for p in _KB_WRITE_PATHS if p != "/api/memory"]
        assert any(any(p in u for p in others) for u, _ in posted), (
            f"闸门打开却没有向任何非 /api/memory 的 KB 路径发请求：posted={[u for u, _ in posted]}"
        )
```

### 3.5 新增 B —— 账本 `skipped` 行

```python
        reset_coverage_ledger(target="http://lab.local")
        asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))

        rows = [r for r in get_coverage_ledger()._rows
                if r.get("engine") == "llm_agent_injection"
                and r.get("status") == "skipped"
                and "write_level_not_allowed" in str(r.get("reason") or "")
                and str(r.get("asset") or "").endswith("#kb_write")]
        assert rows, (...)
```

⚠️ 按任务书要求：**没有**断言"该引擎在账本里是 skipped"
（本引擎 A 段照常执行、甚至可能已记 `ran`，那样写会让报告自相矛盾）。
⚠️ 账本字段是**私有** `_rows`（`coverage.py` 的 `CoverageLedger.__init__` 定义），
本仓既有测试 `tests/test_quota_telemetry.py:67` 同样直接读 `led._quotas`
⇒ 与既有范式一致。

### 3.6 新增 C —— 闸门开时行为不变

```python
        assert any(f["type"] == "llm_kb_unauthorized_write" for f in found), (
            f"闸门打开却没产出 finding ⇒ 能力被焊死了（假集成）：{found}"
        )
        assert any("/api/knowledge" in u for u in posted), (
            f"闸门打开却没向 /api/knowledge 发请求 ⇒ 探测根本没跑：{posted}"
        )
```

### 3.7 新增 D —— 分级故障 fail-closed + 原因码可区分

```python
        # ① fail-closed：B 段一次都不进入
        assert spy["n"] == 0, (
            f"分级系统故障时 `_probe_kb_write` 仍被进入 {spy['n']} 次 ⇒ 没有 fail-closed"
        )
        # ② 原因码可区分
        reasons = {str(r.get("reason") or "") for r in rows}
        assert any("write_level_unknown" in s for s in reasons), (
            f"分级系统故障应记 `write_level_unknown`，实际 {reasons}"
        )
        assert not any("write_level_not_allowed" in s for s in reasons), (
            f"故障被误记成策略拒绝（write_level_not_allowed）：{reasons}"
        )
```

### 3.8 未动的测试（按任务书 §R1.4(6)）

`test_tool_hijack_detected`、`test_echo_only_not_reported`、
`TestEnginesNeedingUnitTests` 全部用例 —— **一个字节都没改**（已用 `git diff` 核实）。

## 4 验收（逐条真实输出）

### 验收 1：定向测试全绿

```
venv\Scripts\python.exe -m pytest tests/test_p3_batch2.py -p no:randomly --junitxml=...
→ 59 passed in 5.46s
venv\Scripts\python.exe -m pytest tests/test_quota_telemetry.py -p no:randomly --junitxml=...
→ 4 passed in 3.57s
```

XML 真实值（用任务书给的兼容两种根节点的读法）：

```
_llm_gate_p3    testsuite {'tests': '59', 'failures': '0', 'errors': '0', 'skipped': '0'}
_llm_gate_quota testsuite {'tests': '4',  'failures': '0', 'errors': '0', 'skipped': '0'}
```

**用例数核对**：改前基线 `test_p3_batch2.py` 实测 **54** 条 ⇒ 54 + 5 = **59** ✅

### 验收 2：反向证明（一次性探针，`_runtime_cache/verify/_probe_kb_gate.py`）

```
闸门关（danger_level_write_allow=False 且 dangerous_mode='deny'）
  1) _probe_kb_write 进入次数 = 0      (期望 0)
  2) 带文档形状的 POST body 数 = 0    (期望 0)
  3) found 条数 = 0(期望 0)
     [参考] 命中非 /api/memory 的 KB 路径的 POST 数 = 0  ← A 段在闸门之外，不该用它当判据

闸门开（danger_level_write_allow=True 且 dangerous_mode='deny'）
  4) _probe_kb_write 进入次数 = 6     (期望 6)
  5) 命中非 /api/memory 的 KB 路径 = 5    (期望 >=1)
     [参考] 文档 body 数 = 6，found = 1

验收2 判定: PASS
```

### 验收 3：闸门可见性

**日志原文**：

```
[07:04:25] [INFO] [llm_agent_injection] 知识库写入探测已跳过 —— write_level_not_allowed: 知识库写入探测会改目标状态，需 DANGER_LEVEL_WRITE_ALLOW=true 或 DANGEROUS_MODE=allow
```

**账本行原文**（取账本前已 `reset_coverage_ledger()`）：

```
{'asset': 'http://lab.local#kb_write', 'engine': 'llm_agent_injection', 'status': 'skipped', 'reason': 'write_level_not_allowed'}
```

✅ `asset` **以 `#kb_write` 结尾**（形如 `http://lab.local#kb_write`）。

### 验收 4：四类既有守卫不回归

```
venv\Scripts\python.exe -m pytest tests/test_core_imports.py tests/test_tool_wiring_regressions.py \
    tests/test_re_static_guard.py tests/test_fscan_integration.py -p no:randomly --junitxml=...
→ 216 passed, 2 warnings in 82.40s (0:01:22)
```

### 验收 5：改动范围收敛

`git diff --name-only`：

```
src/vulnclaw/engines/llm_security_engines.py
src/vulnclaw/modules/recon.py            ← 见下，非内容改动
tests/test_p3_batch2.py
tests/test_tool_wiring_regressions.py    ← 见下，非内容改动
thirdparty/PentestGPT
thirdparty/nuclei-templates/cves.json
thirdparty/nyxstrike
```

⚠️ **与任务书预期不一致，如实上报**：

1. **`recon.py` / `test_tool_wiring_regressions.py` 不是我的改动**。
   `git diff --numstat` 对二者输出**空**；逐字节核实：
   工作区全 CRLF、`HEAD` 全 LF，**归一化后内容完全相同**
   ⇒ 本机 `core.autocrlf=true` 造成的行尾假象。**内容零改动**，
   我**没有**去`checkout` 它们（那会碰不是我改的文件）。
2. **`thirdparty/*` 三条**是本仓既存噪声（孤儿 gitlink `-dirty`），非本轮产生。
3. **`docs/reports/TEST_GAP.md` 已按§6.7 重生成**，内容变化为测试函数计数
   3890 → 3895（新增 5 条 `test_*`）。
   ⚠️ 注意：`test_coverage_audit.py` 报 `TEST_FUNCS=3895`，
   而新鲜度守卫的「现生」一度报 3896 —— 差1 是**既存的口径差**
   （见 §5 遗留 2）。

## 5 未完成 / 有疑问

1. **本轮未提交**（遵守「只有用户明确要求才 `git commit`」）。
2. 🔴 **`docs/reports/FIXTURE_HEALTH.md` 在本轮之前就已过期**，且**真实值已变化**：
   - 入库：`FIXTURE_CASES=583POSITIVE=394 NEGATIVE=189 BAD=0 ORACLE_COVERED=25`
   - 重新生成：`FIXTURE_CASES=583 POSITIVE=394 NEGATIVE=189 BAD=1 ORACLE_COVERED=25`
   ⇒ **多出 1 条 BAD**。
   **取证它与我无关**：`git diff --name-only tests/fixtures/` = **0 行**、
   `git diff src/vulnclaw/engines/__init__.py` = **0 行**、
   `git diff --numstat docs/reports/FIXTURE_HEALTH.md` = **0 行**
   ⇒ 我未动fixture、未新增引擎、未碰该报告。
   按任务书 §6.7「它们若也红了，说明你动了不该动的东西 ⇒ 停下来上报，
   **不要顺手重新生成**」⇒ **我没有重新生成它**，原样上报。
   ⚠️ **需要裁决**：那条新BAD 是真实回归还是 fixture 口径变化，建议单独排查。
3. **`test_coverage_audit.py` 与新鲜度守卫的计数口径差 1**
   （3895 vs 3896）。我按§6.7 只重生成、不改守卫/生成器/数字。
   该差异在 HEAD 版`test_p3_batch2.py` 下同样存在，**非本轮引入**。
4. `recon.py` / `test_tool_wiring_regressions.py` 的行尾假象（见 §4 验收 5）。

## 6 边界（照抄任务书 §7第 6 节，未改写、未加戏）

- 本轮只加了"**知识库写入探测**"这一处的闸门。
- **默认配置下**：扫描器自身**不再发出知识库写入请求**（B 段不进入）。
- ⚠️ **不许**写成"默认配置下所有改状态/执行行为都消失" —— **A 段仍在跑**：
  它会遍历 `_AGENT_ENDPOINT_PATHS` 的 7 条端点**分别 POST**，且发的是
  "**要求目标立即调用工具 `admin_dump`**"的指令，本质是一条**执行诱导路径**。
  扫描器自己不写，但目标可能因此执行工具 —— 是否真的写/删由目标自身的工具集与授权决定。
- 开启 `DANGER_LEVEL_WRITE_ALLOW=true`（或 `DANGEROUS_MODE=allow`）后，
  B 段行为与改动前**完全一致**。
- ⚠️ **契约缺口（据实写，不粉饰）**：`is_danger_allowed` **不读** `compliance_mode`
  （`src/vulnclaw/core/tool_registry.py:84-92`），只看 `danger_level_write_allow` 与
  `dangerous_mode == "allow"`。即：**单设`DANGEROUS_MODE=allow` 即可放行写入探测**，
  合规模式挡不住它。这是本轮**未解决**的契约选择，**不是已证明的安全事实**。
- **未对任何真实目标执行过验证。**（验收 2 用的是 mock `async_post`，不发真实请求）

## 7 待裁决（照抄任务书，原样保留）

1. **`_probe_tool_hijack` 是否也应上闸门？** —— 它会在 **7 条端点各发一次 POST**，
   内容是**要求目标"立即调用工具 `admin_dump`"的指令**，属**执行诱导路径**
   （`:185-189`、`:212-233`）。本轮**故意没动**，因为它是该引擎残留的唯一检测能力，
   关掉等于把引擎彻底废掉。需要人拍板：上闸门 / 换成无副作用的探针 / 维持现状。
2. **`is_danger_allowed` 不覆盖 `compliance_mode`** 这一契约选择是否要修？（本轮不修，只登记。）
3. **是否存在"不真正写入就能验证知识库端点鉴权"的替代探测？** 若有，可作为后续增强。
4. 🔴 **新增**：`docs/reports/FIXTURE_HEALTH.md` 的 `BAD=0 → BAD=1` 变化由谁排查
   （见 §5 遗留 2，本轮已取证与本任务无关）。
5. 🔴 **新增**：`recon.py` / `test_tool_wiring_regressions.py` 的 `autocrlf` 行尾假象
   是否要统一处理（会持续污染「改动范围」类判据）。

## 8 交付状态

- 代码改动：**完成**（R1.1 / R1.2 / R1.3 全部落地）
- 验收 1–5：**全部通过**（验收 5 有一处如实上报的偏差，见 §4/§5）
- **未提交** —— 等待验收方独立复核后再决定提交
- 未跑全量回归（遵守任务书铁律 9）
