# 采纳审计分册二：基础设施面（inv-infra · 2026-11-24）

> 实测环境：venv 3.14.6 + Astral 3.12.14 兜底。通道实测汇总：PyPI JSON 直连全 200（celery 5.7.0/huey 3.5.4/dramatiq 2.2.1/ray 2.60.1/stix2 3.0.2/pycef 1.11/garak 0.17.1/jinja2 3.1.6）；pip download --no-deps cp314 实装验证六包 Saved；z3 wheel 17.1MB 下载成功；gatus v5.38.0/uptime-kuma 2.5.12（api.github 200）；promptfoo npm 0.126.0（⚠ PyPI 同名 0.2.0 是假包勿装）；ECS schema 唯一可行通道=codeload zip 200（raw/jsdelivr 10054）。

## 17 组件总表（状态四分类）

### 需改造
| 组件 | 现状 | 专业替代 | 通道证据 | 建议 |
|---|---|---|---|---|
| task_queue（383L stdlib 文件队列） | O_EXCL .claim + 陈旧回收 + 重试毒丸 | huey 3.5.4 / celery 5.7.0 | PyPI JSON 200 + wheel Saved | huey 作可选后端，不替换协议（协议被 coordinator/worker 动态消费） |
| distributed_coordinator（686L HTTP 多机半环） | register/heartbeat/lease + 令牌桶 + lost 回收 | Celery 5.7.0 / dramatiq / Ray 2.60.1（cp314 win wheel 存在，JSON 文件名实证） | PyPI JSON 200×3 | broker 后端选项旁路接入，不替换半环协议；另有 distributed/ Redis 主从栈并存（已采用，登记即可） |
| siem_export | CSV/JSONL/CEF 手写（judged_by 闭集透传） | stix2 3.0.2 / pycef 1.11 / ECS | stix2 wheel Saved；ECS=codeload zip 200 | **export_stix() + --format stix 纯增量**（P1）；CEF 已合规不换 pycef（1.11 老旧）；ECS 映射手写、schema codeload 取 |
| prompt_registry（2329L 版本化模板+samples 回归） | 纯内存零 LLM 调用 | promptfoo npm 0.126.0 / garak | npm registry 200 | samples→promptfoo yaml 旁路回归；⚠ PyPI 同名 0.2.0 假包；garak 是红队 probe 定位不匹配→不采纳 |
| chain_orchestrator/verifier（cvp1 不执行） | 候选≠漏洞/一环一证/fail-closed | nuclei workflows（治目 3.3.8 在位） | 政策文档口径 | revalidate 步骤可映射 nuclei workflow 作后端之一；聚合/铁律语义自研保留 |
| report_generator（3591L 手写 MD） | md_fence 反围栏逃逸+diff+配色 | jinja2 3.1.6 模板层 | wheel Saved | 骨架层可模板化试点；**另发现：jinja2 在 src 仅 deepsec/poc_generator.py:145 可选 import 且未入依赖段**（降级有告警，轻于 PyJWT 事故同型缺口应补声明） |
| asset_monitor | 报告 diff→复扫→JSONL 告警 | gatus v5.38.0 / Uptime-Kuma 2.5.12 | api.github 200 | 旁路对接：targets→gatus YAML 导出器；扫描闭环不动；外部产品按铁律 3 登记治目 |
| utils（5067L grab-bag） | async_get/原子写/DPAPI+Fernet Cookie 信封 | 无单一库 | DPAPI crypt32 引用实测 | 按域拆分建议而非替换 |

### 可立即抄（快赢）
| 组件 | 现状 | 专业替代 | 通道证据 | 动作 |
|---|---|---|---|---|
| symbolic 引擎 z3 交叉验证 | solver.py 预留 z3_check 钩子（可选后端） | z3-solver 5.4.1.0 | py3-none-win_amd64 wheel 下载成功 exit 0 | **装进 venv 即启用，零代码改动** |
| siem_export stix 格式 | 仅 CSV/JSONL/CEF | stix2 3.0.2 | wheel Saved（py2.py3-none-any） | export_stix() 纯增量 |

### 无替代（自研差异化资产，按铁律 4 已有对照实验支撑）
finding_schema（五级证据+10 态+稳定 ID，STIX/OCSF 仅作导出映射）、emitter（治理闸门，AST 守卫锁定唯一发射入口，pyee 类事件总线不适用）、auth_session 主链（fail-closed 登录探测+凭据重放无对应库；browser_cookie 子项 bc3 0.20.1 可作备选后端，Chrome 新版加密兼容未实装验证）、persistence（stdlib sqlite3 WAL 已是专业用法，ORM 迁移负收益）、form_post/playbook 业务引擎、http_client（httpx[http2] 已用）。

### 已采用（无需动作）
crawler（playwright/scrapling 已用——**任务假设 scrapy 已用不成立，实测 0 命中，无需引入**）、render_session（scrapling→patchright→playwright 池化降级链，pyproject stealth extra 显式声明）、oob_channel（interactsh 1.1.10 run_tool 10 文件接线，自托管内建）、distributed/ Redis 主从栈（redis>=5.0 声明 + fakeredis full extra）。

## Top5 快赢清单
1. stix2 3.0.2 → siem_export export_stix() + --format stix（P1，纯增量不牵闭集守卫）
2. z3-solver 5.4.1.0 → symbolic 交叉验证后端（P2，装即用零代码）
3. promptfoo 0.126.0 npm 旁路 → prompt_registry samples 回归（P2，⚠ PyPI 假包勿装）
4. gatus v5.38.0 旁路 → asset_monitor targets YAML 导出器（P2，扫描闭环不动）
5. jinja2 3.1.6 依赖声明补齐（P2，先修「可选依赖未入依赖段」同型缺口）+ report 骨架模板化试点

## 遗留与未核项（如实披露）
- celery/dramatiq/huey/ray/garak/promptfoo 均未实装进 venv（通道+轮子证据已满，实装牵依赖树与守卫）；ray cp314 win wheel 以 PyPI JSON 文件名实证，未整包下载（60MB+ 本网络有重置波动）
- ECS schema 唯一可行通道=codeload 整包 zip（raw/jsdelivr 本轮 10054）
- browser-cookie3 仅 pip index 证据，Chrome 新版加密兼容未实装
- 临时产物已全部清除（probe×2/chk 轮子缓存/z3dl.log，glob 验证 leftovers=[]）；src/ 未改一字；无 git 操作
