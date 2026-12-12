# AGENTS.md — 给所有 AI 助手的工作约定

本文件是**跨 AI 的统一约定**（CodeBuddy / Cursor / Trae / Claude Code / Copilot …）。
如果你是被接进这个仓库的 AI，**先读第一节** —— 它规定了「记录该写哪里」，
目的是让不同 AI、不同会话之间的上下文不再互相打架。

\---

## 一、记录与文档放哪里（唯一约定）

|内容类型|位置|谁写|说明|
|-|-|-|-|
|**当日工作日志**|`.codebuddy/memory/YYYY-MM-DD.md`|AI（**追加**）|每次实质工作后追加一条，**不要覆盖历史**；文件不存在就新建（这是唯一允许自动新建的文件）|
|**长期记忆 / 项目约定**|`.codebuddy/memory/MEMORY.md`|AI（**就地更新**）|只放**跨会话仍有效**的事实：约定、环境坑、架构要点、用户偏好|
|**正式过程记录**|`docs/records/PROJECT\\\_RECORD.md`|人 / AI|面向交付的完整过程叙述|
|**历史任务清单 / 路线图**|`docs/records/TASKLIST\\\_\\\*.md`|人|归档性质，不再逐条维护|
|**脚本生成的报告**|`docs/reports/`|**脚本**（勿手改）|FIXTURE\_HEALTH / TEST\_GAP / engine\_\* / CODE\_INDEX 等，可随时重生成|
|**人写的规范与设计**|`docs/`（根）与 `docs/design/`|人|THREAT\_MODEL / DATASET\_SPEC / DEPLOYMENT / FINDING\_SCHEMA …|
|**运行时产物**|`\\\_runtime\\\_cache/`|程序|日志 / 报告 / 缓存；已在 `.gitignore`，**不要提交、不要手改**|

**一句话记住**：

* 写「**今天做了什么**」→ `.codebuddy/memory/YYYY-MM-DD.md`
* 写「**项目怎么运作**」→ `docs/`（规范）或 `docs/records/`（过程）
* 生成「**可重建的报表**」→ `docs/reports/`
* **不要在仓库根目录丢新的 `.md`**（根目录只保留 README / CHANGELOG / CONTRIBUTING /
SECURITY / LICENSE 这类标准文件）

\---

## 二、硬性约束（违反会破坏项目）

1. **不新建文件或文件夹**，除非用户明确要求；确需新建时**先说明理由**。
临时脚本放系统 TEMP 或 `\\\_runtime\\\_cache/`，**用完即删**。
2. **改代码用定点替换**（不要重写大文件）；改动后必须 `compile()` 或跑测试验证。
3. `thirdparty/` 是 gitignore 的第三方目录：**不要往里提交**，也不要删用户手动放的
工具（现状：BurpSuite 已于 2026-10-24 移除并由替代链接替——ZAP_2.17.0 / mitmdump /
ysoserial，见 tool_directory.yaml 与 docs/INTEROP.md；引用 Burp 目录存在性的旧记录一律
以当前磁盘为准，勿凭记忆断言）。
4. **测试**：`pytest tests/ -q --tb=short -rfE`。本项目测试量大，长命令请**后台落盘**跑，
不要阻塞会话。
5. **提交**：验证闭环全绿后**默认 `git commit`**（铁律③，2026-12-12 用户定案；消息用 `git commit -F` 文件防转义），无需逐轮请示；push 仍仅在用户明确要求时执行。红线：`_runtime_cache/`、`thirdparty/` 不提交。
6. **仓库根目录零污染**（铁律④，2026-12-12 用户定案）：不在仓库根新建文件/目录；自有临时产物一律进 `_runtime_cache/`（工具状态进 `_runtime_cache/tools_state/`），用完即删。外部工具落在根的产物：对照 `tests/test_layout_guard.py::ALLOWED_ROOT_ITEMS`，已登记的工具产物目录在零引用实证后迁入 `_runtime_cache/tools_state/`；未登记条目视为泄漏当场清理；功能锚定目录（有真实路径引用，如 interactsh-client/、nuclei/）不迁不删。每轮收尾跑 `test_layout_guard` 复验。

\---

## 三、关键环境事实（省得你重新踩一遍）

* 入口：`scan.py` → `src/vulnclaw/`（src-layout，保持不动）；
CLI 形如 `vulnclaw scan -t <url> --profile fast --no-proxy`。
* **流量过代理复核**（ZAP/mitmdump）：设 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量即可
（共享会话已接 `trust_env`，2026-11-23）；ZAP 历史接口地址用 `ZAP_API_URL` 覆盖
（默认 `http://127.0.0.1:8092`）。
* **工具治理权威清单**：`src/vulnclaw/core/data/tool\\\_directory.yaml`
—— **要加工具，先在这里声明**（否则 `tool\\\_available` 解析不到，调用会静默空转）。
* 运行时目录 `\\\_runtime\\\_cache/`；日志 `LOG\\\_DIR` 指向项目根（`core/logger.py`）。
* 本机已知外部限制（不是代码问题）：

  * Docker / Vulhub 靶场**可用**（2026-12-10 实证：daemon 29.9.3 + WSL2 + 6 容器全通）；Docker daemon **默认不自启**，用前先 `Start-Process 'Docker Desktop.exe'` 拉起并轮询 `docker info`（零弹窗做法见 MEMORY.md 2026-11-29 节）；
  * `web.archive.org` 不可达 → waybackurls / waybackrobots 拿不到数据（已显式标记 SKIPPED）；
gau 已默认改用 `commoncrawl,otx,urlscan`；
  * semgrep 在 Python 3.14 无 wheel；codeql 无 release 资产；
  * GitHub 直连常被重置 → 下载需要加速器或用镜像。
* **动手前先看 `scripts/`**：项目自带大量审计/评测脚本
（`tool\\\_governance\\\_audit.py --probe`、`fixture\\\_health\\\_check.py`、`test\\\_coverage\\\_audit.py`、
`eval\\\_prf.py`、`benchmark.py` …），它们的输出就是权威口径。

\---

## 四、守卫：改坏了会被测试拦住

`tests/test\\\_core\\\_imports.py` 与 `tests/test\\\_tool\\\_wiring\\\_regressions.py` 里有一组机械化守卫：

* 配置项不得有**幽灵引用**（`getattr(settings,"x")` 但 settings 没声明）；
* 配置项**不得新增死配置**（声明了没人读）；
* **phases 方法必须绑定**（含"嵌套函数被 `self.` 调用"这一历史事故的专项检测）；
* **主链路冒烟**：真跑 taskgen 并断言产出任务（不是静态检查）；
* 工具**声明 ↔ 调用点**必须对得上，且各清单与治目（唯一权威）一致；
* 能力候选链引用的工具必须已声明；
* **直连 subprocess 不得增长**（治理网只挂在 `run\\\_tool` 上）；
* 工具输出解析契约（nmap / rustscan / cdncheck 等，样本取自真实输出）。

**新增能力时请顺带补守卫**，而不是只靠人工 review —— 本项目历史上多个"测试全绿但功能
从未生效"的缺陷，都是靠这类守卫才暴露出来的。

