# MEMORY.md — pentest_platform 长期记忆

> 跨会话有效的项目事实、约定、环境坑。只在**结论稳定且不重复推导**时才写这里。

---

## 关键约定

### 代码规模（2026-10-05 实测基线）

- `src/vulnclaw`：**275 个Python 文件 / 130,716 行**
- 超大文件（>800行）：**43 个**。最大 `core/utils.py` **4275 行**
- 超长函数（>80 行）：**49 个**。最长 `scan_main.py:main` **862 行**
- 测试：218 文件 / 3280 函数 / 87 引擎 / **GAP=0** / DEPTH=87（健康）
- AI v100 编排层合计 **6941 行**（executor 2427 + taskgen 2268 + orchestrator 2246）

**⚠️ 数行数不要用 PowerShell `(Get-Content).Count`**——会少算
（`core/utils.py` 被数成 3794，实际 4275）。用 Python `len(text.splitlines())`。

---

## 环境坑（本机已知，非代码问题）

| 项| 说明 |
|---|---|
| Docker / Vulhub | **虚拟化未启用** → 不可用，代码会如实报告沙箱降级 |
| `web.archive.org` | 不可达 → waybackurls/waybackrobots 拿不到数据 |
| semgrep | Python 3.14 无 wheel |
| codeql | 无 release 资产 |
| GitHub直连 | 常被重置 → 下载需加速器或镜像 |
| 本机 GPU | **无 NVIDIA GPU**（`nvidia-smi` 不存在）→ 无法本地跑开源大模型 |

---

## 工具治理要点

### `TOOL_DENYLIST`（`.env:293`）是有意降级，不是缺口

```
TOOL_DENYLIST=interactsh-client,ehole,fff,gospider,waybackurls,waybackrobots
```

**⛔ 严禁补 `interactsh-client`。** 事故档案
`docs/records/2026-09-29-nuclei-interactsh-hang.md` 记录：nuclei 启动即向境外
interactsh 注册，本环境不可达 ⇒ **卡死、一个目标请求都不发**。
项目有自建 OOB 通道（`core/oob_channel.py` + webhook），不依赖境外基础设施。

### 权威解析器在`tool_governance.py`，不在 PATH

裸敲 `<tool>` 可能命中 PATH 里的坏包装入口。**判断某工具是否可用，
必须用 `src/vulnclaw/core/tool_governance.py` 的公开 API
（`get_governance()` / `integrity_check()`），不能裸敲。**

`tool_governance.py` 已有 `integrity_check` + `_sha256_file` + `.quarantined-<ts>`
**哈希钉定兜底**——所以「版本没钉」的实际风险比表面数字低。

### `tool_directory.yaml` 字段名

版本字段是 **`ver`**，不是 `version`。当前 30 个工具，钉定率 46.7%。

---

## 分析纪律（2026-10-05 血泪教训）

> **凡涉及"某工具/能力是否可用"的结论，必须至少两条独立路径交叉验证：**
> 1. 审计脚本输出（`scripts/*.py`）
> 2. 项目权威解析器（`core/tool_governance.py` 公开 API）
> 3. 配置层声明（`.env` 的 `TOOL_DENYLIST`、`tool_directory.yaml`）

**为什么**：初版诊断只看了 `tool_governance_audit.py --probe` 的输出，
据此断定 "sqlmap 根本不存在 → SQL 注入静默失效" 并定为 P0。
实际 sqlmap 通过 `thirdparty/sqlmap/sqlmap.py` **完全可用**。
**只���探针输出就写 P0，比不写更危险——它会让人去"修复"一个没坏的组件。**

同类错误：把「有意禁用」当成「可补齐的缺口」。

---

## 成本结构（为什么 AI 辅助开发必须走scripts 路线）

13 万行代码 + 43 个上帝模块 ⇒ 任何让 AI "完整读完本项目"的行为都是 token 黑洞：

| 方案 | 100M tokens 成本 |
|---|---|
| 只用最便宜的 DeepSeek Flash 闲时 | ¥88（仍超20 元预算 4.4倍） |
| GPT-6.1 Sol（能力持平档） | ¥2592 |

**正确路线**：跑 `scripts/` 现成审计脚本拿权威数据→ 让 AI 基于数据写方案，
成本接近 0。这与 AGENTS.md 第三节一致。

---

## 报告位置

- `docs/records/SCANNER_DIAGNOSIS_20261005.md` — 扫描器诊断（已按复核修订定级）