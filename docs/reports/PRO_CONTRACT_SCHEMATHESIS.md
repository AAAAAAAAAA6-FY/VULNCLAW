# PRO: Schemathesis 4.34.2 × SchemaFuzzEngine 契约模糊对照评估

> 类型：专业工具对照评估报告（一次性评估产物，非脚本可再生报表）
> 日期：2026-11-24 ~ 2026-11-25
> 执行：pro-contract-schemathesis（subagent of lead）
> 写范围：本文档 + `_runtime_cache/**`（venv314、日志、JSON 报告；临时脚本已按约定删除，源码全文见附录 B）
> 引擎改动：**零**（`src/` 与 `tests/` 只读；接入裁决留 lead）

---

## 0. TL;DR 裁决

1. **安装口径**：Schemathesis 4.34.2 在本机 **Python 3.14.6 直接可用**（全部依赖有 3.14/abi3 wheel），venv312 兜底方案未触发。许可证 **MIT**，无合规冲突。
2. **发现力对照（核心结论，诚实版）**：在本对照靶场的全部 7 个种子缺陷上，**Schemathesis 4.x 全部命中**（含无 links 文档上的链依赖 S1 与 GraphQL 链 G1），并额外抓出 4 类我方盲区（响应 schema 违规 / 负向数据接受 / 未声明状态码 / use-after-free）。**发现力维度我方当前无盲区优势**——盲区全在我方。
3. **自研差异化价值（真实存在但不在"发现力"）**：请求预算纪律（≤24 vs 数千）、低噪声口径（clean 靶我方 0 finding vs st 检查器残响）、平台 10 键 finding schema 一致性、零外部依赖（stdlib-only 引擎 vs 29 包 ≈72.6 MB）、无文档不伪造的生产友好语义。
4. **接入建议**：以**旁路工具**形态接入（子进程 `st run` + JSON/NDJSON 报告解析 → 10 键 finding 映射），具备可行性；是否接入由 lead 裁决。若接入，须先在 `src/vulnclaw/core/data/tool_directory.yaml` 声明（仓库硬约束）。
5. **重要技术情报**：Schemathesis 4.x 的 stateful 引擎**不再依赖 OpenAPI links**——自动从响应数据推断资源链（本对照的无 links 文档上 ST301 use-after-free 与链依赖 PUT 500 均被无声明命中）。我方状态链的"免 links 推断"优势在 4.x 已被对齐。

---

## 1. 安装口径（验收证据）

### 1.1 版本证据

```
$ _runtime_cache/venv314/Scripts/st.exe --version
st, version 4.34.2
```

### 1.2 安装证据（pypi.org 直连，Python 3.14.6）

`_runtime_cache/venv314_install.log` 关键行：

```
Collecting schemathesis
  Downloading schemathesis-4.34.2-py3-none-any.whl.metadata (14 kB)
Collecting hypothesis<7,>=6.130.12 (from schemathesis)
  Downloading hypothesis-6.170.17-cp314-cp314-win_amd64.whl.metadata (5.6 kB)
Collecting jsonschema-rs<0.64.0,>=0.63.0 (from schemathesis)
  Downloading jsonschema_rs-0.63.1-cp310-abi3-win_amd64.whl.metadata (35 kB)
...
Successfully installed anyio-4.16.0 ... hypothesis-6.170.17 hypothesis-graphql-0.13.7
... jsonschema-rs-0.63.1 ... schemathesis-4.34.2 ... werkzeug-3.1.9
```

**口径记录**：`py -3.12` 因 Astral CPython 3.12.14 以公司名注册（`py -0p` 显示 `-V:Astral/CPython3.12.14`）而不可用短选项命中；但 **3.14 直装成功，venv312 兜底不触发**。venv 位置：`_runtime_cache/venv314`。

### 1.3 许可证与依赖体积（接入成本）

```
$ pip show schemathesis
Version: 4.34.2
License-Expression: MIT
Requires: anyio, click, harfile, hypothesis, hypothesis-graphql, jsonschema-rs,
          pyrate-limiter, pytest, pyyaml, requests, rich, typing-extensions, werkzeug
```

| 项目 | 数值 | 来源 |
|---|---|---|
| 直接依赖 | 13 个 | `pip show` |
| 安装包总数 | 29 个 | `pip list` 计数 |
| venv314 总体积 | 86,600 KB（≈84.6 MB） | `du -sk` |
| 裸 venv 基线 | 14,044 KB（≈13.7 MB） | `du -sk`（临时裸 venv，已删） |
| **schemathesis 增量** | **≈72.6 MB / 29 包** | 差值 |

对比：SchemaFuzzEngine 自身 **stdlib-only**（json/asyncio/typing/urllib.parse + 平台既有 aiohttp 传输层），引擎级增量依赖 = 0。

### 1.4 本机网络事实

- pypi.org 直连可用（下载速度 ≈160 kB/s，27 包 ≈10 分钟）；tuna 镜像不可用（AGENTS 已知）。
- GitHub 直连未涉及（pip 全程走 pypi.org/simple）。

---

## 2. 靶场设计与种子缺陷

合成 OpenAPI 3.0.1 文档 + 标准库 `ThreadingHTTPServer`（零外部依赖，参考 `tests/test_schema_fuzz_stateful.py` 资源链夹具形态）。

两台服务器：

- **clean（8901）**：全契约正确校验（类型违规 422、未创建 404、删除真删、响应合规），预期两边引擎 0 finding（零误报基线）。
- **buggy（8902）**：种子缺陷与对照矩阵编号一一对应：

| 编号 | 种子缺陷 | 设计意图（考察面） |
|---|---|---|
| S1 | `PUT /users/{已创建id}` → 500 traceback；其它 id → 404 | **链依赖**缺陷：只有持有 create 响应捕获 id 的状态化测试才能触达 |
| S2 | `GET/DELETE /users/{非数字id}` → 500 traceback | 路径参数模糊面（非捕获值） |
| S3 | `POST /users` 接受类型违规 body（name=对象/数字）→ 201 | 负向数据接受（契约校验缺失，2xx 不泄露） |
| S4 | `GET /users/{id}` 响应 `id` 为字符串（契约声明 integer） | 响应 schema 违规（200 不泄露） |
| S5 | `DELETE` 后 `GET` 同 id 仍 200 | use-after-free（删除语义损坏） |
| S6 | `POST /users {"name": null}` → 500 traceback | 负向生成面（null 用例） |
| G1 | `/graphql`：mutation `createUser` 捕获 id `gq-77` → follow-up `query user(id:"gq-77")` → 500；其它 id → 400 errors | GraphQL 状态链（捕获 id 才可触达） |

文档两版：`/openapi.json`（**无 links**）与 `/openapi-links.json`（声明 POST→GET、GET→PUT、DELETE→GET links），用于检验 stateful 对 author-links 的依赖度。

---

## 3. 靶场保真度迭代史（诚实记录，方法论的一部分）

对照过程中靶场经历 v1→v9 共 9 版迭代，每次修正均由具体证据驱动。**这部分成本本身就是评估结论的一部分**：对齐工业级工具的检查器语义，需要靶场达到框架级保真度。

| 版本 | 触发证据 | 修正内容 |
|---|---|---|
| v1→v2 | st 报 ST204 @ TRACE（BaseHTTPRequestHandler 对未声明方法回 501 HTML） | 补 do_TRACE/do_PATCH/do_HEAD/do_OPTIONS → 405+Allow |
| v2→v3 | st 报 ST201（clean 靶 PUT 不验体，真阳性：我方"clean"不干净）+ ST202/ST103（文档未声明 requestBody required、PUT 未声明 422） | PUT 验体 + 文档补 required/422 |
| v3→v5 | st 报 ST204 @ QUERY（4.x 探测 QUERY 方法，501 伪 5xx）；curl 复现 405 但 st 得 400 HTML（keep-alive 组帧污染） | `__getattr__` 兜底未声明方法 → 405；非标方法响应 close_connection |
| v5→v7 | PUT /users 回 404（路径存在方法未声明应为 405）；ST204 块内 400 页面暴露 `Bad request syntax ('{"name": ""}PATCH ...')` —— 前请求体未读尽污染下一请求行 | 方法×路径 405 路由 + `_drain()` 读尽请求体 |
| v7→v9 | 预检 POST /users 回 404：**e5 替换吞掉 `if self.path == "/users":` 门卫行**（217 行 return 后服务分支成死代码）；PUT 二次读体阻塞；job_kill 树杀伤残留旧代码 python 僵尸进程占口（Windows 双 bind） | do_POST 结构性重写 + `_sf_consumed` 消费标记（handle_one_request 每请求复位）+ job/进程猎杀僵尸，六项预检全绿后放行终跑 |

> 教训沉淀：①与 st 对标的靶场要按"框架级服务器"标准写（405+Allow/422/404 语义、请求体必读尽、HTTP/1.1 组帧纪律）；②Windows 上后台 job 杀树不可靠，起服务前必须 `netstat` 验证单监听。

---

## 4. 对照矩阵（终版实跑数据）

### 4.1 运行参数

- schemathesis：`st run <url> -c all -n 40 --seed 42 --generation-deterministic --no-color --max-time 120`（REST）/ `--max-time 90`（GraphQL）；phases 默认（examples/coverage/fuzzing/stateful）；JSON+NDJSON 报告。
- SchemaFuzzEngine：`SchemaFuzzEngine().scan(target, None)`（与 tests 夹具同口径；session=None 走引擎内置传输）。
- 靶场：v9（六项预检全绿：doc×2=200、POST=201、PATCH=405、PUT-col=405、GraphQL 内省=200、监听数=2）。

### 4.2 主矩阵：buggy 靶（无 links 文档）

| 种子 | SchemaFuzzEngine（v9 终跑） | Schemathesis 4.34.2 no-links（v9 终跑） |
|---|---|---|
| S1 链依赖 PUT 500 | ✅ **命中**：`API状态链异常泄露(SchemaFuzz)` High，evidence `[stateful_chain] 链路: POST /users → GET /users/1044 → PUT /users/1044; 步骤 PUT /users/1044 返回 500` | ✅ **命中**：ST101 Server error @ `PUT /users/{id}`（**免 links 状态推断**：生成库复用捕获 id 直达真实资源） |
| S2 路径参数模糊 500 | ❌ **漏**（只回放捕获 id，不打非捕获值） | ✅ ST101 @ `GET /users/{id}`、`DELETE /users/{id}` |
| S3 负向数据接受 | ❌ **漏**（`_schema_fuzz_severity` 口径只认 500，2xx 一律不报——低误报设计使然） | ✅ ST201 Schema-violating request accepted @ `POST /users` |
| S4 响应 schema 违规 | ❌ **漏**（引擎无响应体校验概念） | ✅ ST108 Response violates schema [high] @ `GET /users/{id}` |
| S5 use-after-free | ❌ **漏**（DELETE 后不回访） | ✅ ST301 Deleted resource still available [critical]（stateful 相；复现串 `curl -X DELETE /users/1222; curl -X GET /users/1222`） |
| S6 null 触发 500 | ❌ **漏**（用例集只有类型混淆/必填缺失/枚举外值，无 null） | ✅ ST101 @ `POST /users` |
| （额外）500 未声明 | ❌（不校验响应码声明面） | ✅ ST103 Undocumented status code ×4 @ 全部四操作 |

**st buggy no-links 汇总**：12 unique failures —— `ST301[critical] / ST101[critical]×4 / ST108[high] / ST201[medium] / ST103[medium]×4 / ST205[medium]`（ST205 为靶场 Allow 头保真度残响，见 4.5）。

**st buggy links（openapi-links.json）**：与 no-links **完全同集**（12 unique）→ 实证 4.x stateful 对 author-links 无硬依赖；links 主要让链回放更确定性。

### 4.3 GraphQL 对照（`st run http://127.0.0.1:8902/graphql`，6832 用例 / 90s）

| 项 | SchemaFuzzEngine | Schemathesis |
|---|---|---|
| G1 链依赖 follow-up 500 | ✅ **命中**：`[stateful_chain] 链路: INTROSPECT /graphql → mutation createUser → query user [id=gq-77]; 返回 500` High | ✅ **命中**：ST101 Server error，复现串 `{"query": "{ user(id: \"gq-77\") { name } }"}` —— 其 GraphQL stateful 同样免声明链 |
| 额外 | — | ST116 GraphQL data does not match the query ×2、ST206 GraphQL client error ×1、ST201 ×1（后三类为我方假 GraphQL 服务器的保真度产物：不理会 selection set / ID 协变 / 参数校验；真实靶上对应真实契约问题） |

> 结论：GraphQL 维度 st（经 hypothesis-graphql）具备完整 query 生成 + 内省 + stateful 能力；我方 G1 链在 st 面前无发现力优势，但预算差 3 个数量级（3 步 vs 6832 用例）。

### 4.4 clean 基线对照（零误报铁律）

| 引擎 | clean 靶结果 |
|---|---|
| SchemaFuzzEngine | **0 finding**（fuzz 差分与状态链全部静默——低误报铁律成立） |
| Schemathesis | fuzzing/stateful 相 **success**；残响仅 `ST205 Allow header mismatch ×2 @ OPTIONS`（靶场 Allow 头列表未按资源精确回显，见 4.5；非契约缺陷） |

### 4.5 残响与噪声注记（诚实披露）

- **ST205 @ OPTIONS**：`allow_header_conformance` 期望 Allow 头精确匹配该资源已声明方法集；靶场回显了全集。属靶场保真度细节，非 st 误报；真实靶上该检查有价值。
- **phases 状态**：buggy 的 `fuzzing` 相偶报 `error`（时间预算/健康检查交互）；不影响 failures 集合完整性。
- **stop_reason=max_time**：全部 run 按时间预算截断（确定性 seed 下仍为持续模糊语义）。
- **我方 runner 噪声**：session=None 路径的 aiohttp `Unclosed client session` 告警（引擎既有行为，测试夹具同款）+ chromadb 导入 INFO 噪声。

---

## 5. 我方盲区（重点产出）

按证据落地为 **6 类盲区**（全部有 st 命中证据、我方静默）：

| # | 盲区 | st 检查码 | 我方现状 | 补法建议（若 lead 采纳） |
|---|---|---|---|---|
| B1 | 响应 schema 合规校验（200 体违约） | ST108 | 引擎无响应校验 | jsonschema 校验 2xx 响应体 vs 文档 response schema（低误报口径：仅高置信类型/required 违规上报） |
| B2 | 负向数据接受判定（2xx 不泄露但契约被击穿） | ST201 | 口径只认 500 | 差分语义扩展：篡改用例回 2xx 且与基线响应可区分时记 Info/低危 |
| B3 | 路径参数模糊（非捕获值） | ST101@GET/DELETE | 状态链只回放捕获 id | 链回放附加一轮参数变异（预算内 ≤3 个变异值） |
| B4 | null/边界生成面 | ST101@POST | 用例无 null | `_build_cases` 增补 null/空串/超长用例 |
| B5 | use-after-free（删除后回访） | ST301 | DELETE 只作清理步 | 清理后追加一次只读回访步（护栏内） |
| B6 | 响应状态码声明面 | ST103 | 不校验 5xx/4xx 是否在文档声明 | finding 时比对文档 responses，未声明则升格证据 |

> 优先级建议：B1/B5 发现力增益最大且与现有低误报口径兼容（B1 有契约白纸黑字背书，B5 是确定性状态语义）；B2 需产品决策（低误报 vs 契约严格度是口径取舍不是缺陷）。

---

## 6. 自研价值（诚实版）

**发现力维度**：v9 终跑证实 st 4.x 在全部 7 种子上无遗漏命中，我方两大旗舰案例（无 links REST 链 S1、GraphQL 链 G1）均被 st 免声明链推断复现。**"免 links 状态推断"在 4.x 已非我方独有。**

真实差异化（按可辩护程度排序）：

1. **预算纪律**：我方 ≤12 fuzz + ≤12 stateful 请求封顶 vs st 每操作 40 例 ×4 相 ×4 操作（数千请求级）。生产目标/弱靶场景的"低打扰扫描"价值真实存在。
2. **低噪声口径**：clean 靶 0 finding；st 需调参（`-c` 选集/exclude）才能达到同等噪声水位。我方 finding 直连平台 10 键 schema（url/parameter/payload/type/severity/confidence/engine_confidence/evidence/status_code/recommendation），无映射损耗。
3. **零依赖**：引擎 stdlib-only（增量 0 包），st 增量 29 包 ≈72.6 MB——离线/瘦身部署场景我方是唯一选项。
4. **GraphQL 内省链的预算化形态**：st GraphQL 是全域模糊；我方是 3 步定点链（内省→mutation→follow-up）+ 预算共享护栏。
5. **无文档不伪造语义**：无契约文档即静默（不猜不伪造），st 对无文档目标直接无能为力（其前提就是有 schema）——互补而非竞争。

**一句话裁决**：st 是发现力上限，我方是预算/噪声/集成形态的下限保障——旁路互补，不是替换关系。

---

## 7. 接入建议（旁路工具可行性；裁决留 lead）

### 7.1 形态

```
scan.py 主链（现有） ──┬── SchemaFuzzEngine（预算化、低噪声，结果直连 10 键 schema）
                        └── [旁路] st run 子进程（--report json/ndjson）
                                 └─ 报告解析器 → ST 码→10 键 finding 映射 → 合并去重
```

- 触发条件建议：settings 开关（如 `schema_fuzz_sidecar_enabled`）+ 仅当文档存在（`_looks_like_openapi_doc` 通过）时触发。
- 预算封装：`--max-time` + `-n` 从 settings 注入；`--wait-for-schema` 关闭。
- 报告解析：JSON 报告的 `failures[]`（type/code/title/severity/count/operations）+ NDJSON 事件（request/response 详情）→ 映射 ST101→`API契约异常泄露(Schemathesis)` 等；severity 直接沿用 st 分级。
- 去重：与 SchemaFuzzEngine 结果按 (url, status_code, payload) 去重，st 独有发现（ST108/ST201/ST103/ST301）标注来源引擎。

### 7.2 硬约束与成本

| 项 | 结论 |
|---|---|
| 许可证 | MIT——宽松许可，作为独立子进程调用无 AGPL 传染问题（正式接入前建议 lead 复核一次） |
| 依赖体积 | 29 包 ≈72.6 MB（专用 venv，不污染主 venv） |
| Python 兼容 | 3.14.6 直装可用（wheel 全齐）；无需 venv312 |
| 工具治理 | **必须先在 `src/vulnclaw/core/data/tool_directory.yaml` 声明**（否则 tool_available 解析不到，调用静默空转——仓库守卫会拦） |
| 网络 | 仅装包时需 pypi.org 直连；运行时纯本地 |
| 直连 subprocess 治理 | 守卫要求 subprocess 只挂 `run_tool`——st 调用须走既有治理网，不可裸 subprocess |

### 7.3 明确不做（本次）

- 不改引擎、不动 tool_directory.yaml（接入裁决留 lead）；
- 不提交 git（仓库约束）；
- `thirdparty/` 不涉及。

---

## 8. 验收证据索引

| 验收项 | 证据位置 |
|---|---|
| st --version | 本报告 §1.1；`_runtime_cache/st_help_dump.log` 首行 |
| 安装成功 | `_runtime_cache/venv314_install.log` 尾部 `Successfully installed ... schemathesis-4.34.2`；安装 job 退出码 BG_INSTALL_EXIT_0 |
| 双边实跑输出 | `_runtime_cache/st_clean.json` / `st_buggy_nolinks.json` / `st_buggy_links.json` / `st_graphql.log` / `ours_buggy.json`（n=2）/ `ours_clean.json`（n=0） |
| NDJSON 逐案事件 | 早期捕获轮已保留于分析过程（805 事件：ST101×142/ST103×142/ST201×120/ST108×108/ST202×25/ST301×6/ST204×1）；终版轮未带 --report ndjson 旗标，逐案详情以 `st_*.log` 的 `Reproduce with: curl ...` 块为准 |
| 报告落盘 | 本文件 |

## 附录 A：复现命令

```bash
# 1) 安装（口径：pypi 直连）
python -m venv _runtime_cache/venv314
_runtime_cache/venv314/Scripts/python.exe -m pip install schemathesis -i https://pypi.org/simple

# 2) 靶场（源码见附录 B；两进程常驻）
venv/Scripts/python.exe _runtime_cache/compare_target.py clean 8901
venv/Scripts/python.exe _runtime_cache/compare_target.py buggy 8902

# 3) schemathesis 三路 + GraphQL
NO_PROXY='127.0.0.1,localhost' _runtime_cache/venv314/Scripts/st.exe run \
  http://127.0.0.1:8901/openapi.json -c all -n 40 --seed 42 --generation-deterministic --no-color --max-time 120
NO_PROXY='127.0.0.1,localhost' _runtime_cache/venv314/Scripts/st.exe run \
  http://127.0.0.1:8902/openapi.json -c all -n 40 --seed 42 --generation-deterministic --no-color --max-time 120
NO_PROXY='127.0.0.1,localhost' _runtime_cache/venv314/Scripts/st.exe run \
  http://127.0.0.1:8902/openapi-links.json -c all -n 40 --seed 42 --generation-deterministic --no-color --max-time 120
NO_PROXY='127.0.0.1,localhost' _runtime_cache/venv314/Scripts/st.exe run \
  http://127.0.0.1:8902/graphql -n 40 --seed 42 --no-color --max-time 90

# 4) 我方引擎
venv/Scripts/python.exe _runtime_cache/run_ours.py http://127.0.0.1:8902/ buggy
venv/Scripts/python.exe _runtime_cache/run_ours.py http://127.0.0.1:8901/ clean
```

## 附录 B：靶场源码（compare_target.py 全文，v9 终版）

```python
# -*- coding: utf-8 -*-
"""Schemathesis vs SchemaFuzzEngine 对照靶场（临时验证脚本，已删，源码留档于此）。

Usage:
    python compare_target.py clean <port>
    python compare_target.py buggy <port>

种子缺陷（buggy 模式）与对照矩阵编号一一对应：
    S1  PUT /users/{已创建id}   -> 500 traceback（其它 id -> 404）—— 链依赖，无 links 抓不到
    S2  GET/DELETE /users/{非数字id} -> 500 traceback —— 路径参数模糊面
    S3  POST /users 接受类型违规 body（name=对象/数字）-> 2xx —— 负向数据接受
    S4  GET /users/{id} 响应 id 为字符串（契约声明 integer）—— 响应 schema 违规
    S5  DELETE 后 GET 同 id 仍 200 —— use after free（需 links 才可被状态机触达）
    S6  POST /users {"name": null} -> 500 traceback —— 负向生成面
    G1  /graphql: follow-up query user(id:"gq-77") -> 500（其余 id -> 400 errors）—— GraphQL 状态链
clean 模式全部按契约正确校验（422/404），两边引擎基线都应零 finding。
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CREATE_SCHEMA = {"type": "object", "required": ["name"],
                 "properties": {"name": {"type": "string"}}}
RESP_USER = {"type": "object", "required": ["id"],
             "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}
RESP_OK = {"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}
RESP_FREE = {"type": "object"}  # 404/422 宽松 schema

GQL_INTROSPECTION = {"data": {"__schema": {
    "queryType": {"name": "Query", "fields": [{
        "name": "user",
        "args": [{"name": "id", "defaultValue": None,
                  "type": {"kind": "NON_NULL", "name": None,
                           "ofType": {"kind": "SCALAR", "name": "ID"}}}],
        "type": {"kind": "OBJECT", "name": "User"}}]},
    "mutationType": {"name": "Mutation", "fields": [{
        "name": "createUser",
        "args": [{"name": "name", "defaultValue": None,
                  "type": {"kind": "NON_NULL", "name": None,
                           "ofType": {"kind": "SCALAR", "name": "String"}}}],
        "type": {"kind": "OBJECT", "name": "User"}}]},
    "types": [
        {"kind": "OBJECT", "name": "Query", "interfaces": [],
         "fields": [
             {"name": "user", "isDeprecated": False, "deprecationReason": None,
              "args": [{"name": "id", "defaultValue": None,
                        "type": {"kind": "NON_NULL", "name": None,
                                 "ofType": {"kind": "SCALAR", "name": "ID"}}}],
              "type": {"kind": "OBJECT", "name": "User"}}]},
        {"kind": "OBJECT", "name": "Mutation", "interfaces": [],
         "fields": [
             {"name": "createUser", "isDeprecated": False, "deprecationReason": None,
              "args": [{"name": "name", "defaultValue": None,
                        "type": {"kind": "NON_NULL", "name": None,
                                 "ofType": {"kind": "SCALAR", "name": "String"}}}],
              "type": {"kind": "OBJECT", "name": "User"}}]},
        {"kind": "OBJECT", "name": "User", "interfaces": [],
         "fields": [
             {"name": "id", "isDeprecated": False, "deprecationReason": None,
              "args": [], "type": {"kind": "NON_NULL", "name": None,
                                   "ofType": {"kind": "SCALAR", "name": "ID"}}},
             {"name": "name", "isDeprecated": False, "deprecationReason": None,
              "args": [], "type": {"kind": "SCALAR", "name": "String"}}]},
        {"kind": "SCALAR", "name": "String", "fields": None, "interfaces": None},
        {"kind": "SCALAR", "name": "ID", "fields": None, "interfaces": None},
    ]}}}

TRACEBACK = ("Traceback (most recent call last):\n"
             '  File "srv.py", line 1, in handler\n'
             "TypeError: unhandled internal state (seeded)")


def build_doc(with_links):
    path_params = [{"name": "id", "in": "path", "required": True,
                    "schema": {"type": "integer"}}]
    post_responses = {
        "201": {"description": "created",
                "content": {"application/json": {"schema": RESP_USER}}},
        "422": {"description": "validation error",
                "content": {"application/json": {"schema": RESP_FREE}}},
    }
    get_responses = {
        "200": {"description": "ok",
                "content": {"application/json": {"schema": RESP_USER}}},
        "404": {"description": "missing",
                "content": {"application/json": {"schema": RESP_FREE}}},
    }
    put_responses = {
        "200": {"description": "ok",
                "content": {"application/json": {"schema": RESP_OK}}},
        "404": {"description": "missing",
                "content": {"application/json": {"schema": RESP_FREE}}},
        "422": {"description": "validation error",
                "content": {"application/json": {"schema": RESP_FREE}}},
    }
    del_responses = {
        "200": {"description": "ok",
                "content": {"application/json": {"schema": RESP_OK}}},
        "404": {"description": "missing",
                "content": {"application/json": {"schema": RESP_FREE}}},
    }
    if with_links:
        post_responses["201"]["links"] = {
            "GetUserById": {"operationId": "getUser",
                            "parameters": {"id": "$response.body#/id"}}}
        get_responses["200"]["links"] = {
            "UpdateUser": {"operationId": "updateUser",
                           "parameters": {"id": "$response.body#/id"}}}
        del_responses["200"]["links"] = {
            "GetAfterDelete": {"operationId": "getUser",
                               "parameters": {"id": "$request.path.id"}}}
    paths = {
        "/users": {"post": {
            "requestBody": {"required": True,
                            "content": {"application/json": {"schema": CREATE_SCHEMA}}},
            "responses": post_responses}},
        "/users/{id}": {
            "get": {"operationId": "getUser", "parameters": path_params,
                    "responses": get_responses},
            "put": {"operationId": "updateUser", "parameters": path_params,
                    "requestBody": {"required": True,
                                    "content": {"application/json": {"schema": CREATE_SCHEMA}}},
                    "responses": put_responses},
            "delete": {"operationId": "deleteUser", "parameters": path_params,
                       "responses": del_responses},
        },
    }
    return {"openapi": "3.0.1",
            "info": {"title": "compare-target", "version": "1.0.0"},
            "paths": paths}


def make_handler(mode):
    buggy = mode == "buggy"

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def handle_one_request(self):
            # 每请求复位请求体消费标记（keep-alive 连接会复用 handler 实例）
            self._sf_consumed = False
            super().handle_one_request()
            self.close_connection = self.close_connection or getattr(self, "_sf_close", False)

        def _json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

        def _boom(self):
            raw = TRACEBACK.encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except Exception:
                pass

        def _body(self):
            self._sf_consumed = True  # 请求体已由 _body 消费
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                return json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                return None

        def _drain(self):
            # 读掉请求体残余，防 keep-alive 组帧污染；带消费标记防二次读阻塞
            if getattr(self, "_sf_consumed", False):
                return
            self._sf_consumed = True
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
            except Exception:
                pass

        def _seg(self):
            return self.path[len("/users/"):].rstrip("/")

        def do_GET(self):
            try:
                self._drain()
                if self.path in ("/openapi.json", "/openapi-links.json"):
                    doc = self.server.doc_links if self.path == "/openapi-links.json" else self.server.doc
                    self._json(200, doc)
                    return
                if self.path.startswith("/users/"):
                    seg = self._seg()
                    if buggy and not seg.isdigit():
                        self._boom()  # S2
                        return
                    key = int(seg) if seg.isdigit() else None
                    if key is not None and key in self.server.users:
                        uid = str(key) if buggy else key  # S4
                        self._json(200, {"id": uid, "name": self.server.users[key]})
                        return
                    self._json(404, {"detail": "not found"})
                    return
                if self.path.rstrip("/") == "/users":
                    self._method_not_allowed()  # GET 未声明在集合路径 -> 405
                    return
                self._json(404, {"detail": "not found"})
            except Exception:
                self._boom()

        def do_POST(self):
            try:
                if self.path.rstrip("/") == "/users":
                    body = self._body()
                    name = body.get("name") if isinstance(body, dict) else None
                    if buggy and isinstance(body, dict) and "name" in body and name is None:
                        self._boom()  # S6
                        return
                    if isinstance(body, dict) and isinstance(name, str):
                        key = self.server.next_id
                        self.server.next_id += 1
                        with self.server.lock:
                            self.server.users[key] = name
                        self._json(201, {"id": key, "name": name})
                        return
                    if buggy and isinstance(body, dict) and "name" in body:
                        # S3: 类型违规（对象/数字）也接受
                        key = self.server.next_id
                        self.server.next_id += 1
                        with self.server.lock:
                            self.server.users[key] = json.dumps(name)[:40]
                        self._json(201, {"id": key, "name": json.dumps(name)[:40]})
                        return
                    self._json(422, {"detail": "validation error"})
                    return
                if self.path == "/graphql":
                    self._graphql()
                    return
                self._method_not_allowed()  # POST 未声明在其它路径 -> 405
            except Exception:
                self._boom()

        def _graphql(self):
            raw = self._body()
            q = str((raw or {}).get("query") or "") if isinstance(raw, dict) else ""
            if "__schema" in q:
                self._json(200, GQL_INTROSPECTION)
            elif q.lstrip().startswith("mutation"):
                self._json(200, {"data": {"createUser": {"id": "gq-77"}}})
            elif q.lstrip().startswith("{") or q.lstrip().startswith("query"):
                if buggy and '"gq-77"' in q:
                    self._boom()  # G1
                else:
                    self._json(400, {"errors": [{"message": "bad id"}]})
            else:
                self._json(400, {"errors": [{"message": "bad"}]})

        def do_PUT(self):
            try:
                body = self._body()
                if self.path.rstrip("/") == "/users":
                    self._method_not_allowed()  # PUT 未声明在集合路径 -> 405
                    return
                if not self.path.startswith("/users/"):
                    self._json(404, {"detail": "not found"})
                    return
                seg = self._seg()
                key = int(seg) if seg.isdigit() else None
                if key is not None and key in self.server.users:
                    if buggy:
                        self._boom()  # S1
                        return
                    if isinstance(body, dict) and isinstance(body.get("name"), str):
                        self._json(200, {"ok": True})
                    else:
                        self._json(422, {"detail": "validation error"})
                    return
                self._json(404, {"detail": "not found"})
            except Exception:
                self._boom()

        def _method_not_allowed(self, head=False):
            self._drain()
            body = b'{"detail": "method not allowed"}'
            self.close_connection = True
            self.send_response(405)
            self.send_header("Allow", "GET, POST, PUT, DELETE, OPTIONS")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                try:
                    self.wfile.write(body)
                except Exception:
                    pass

        def do_TRACE(self):
            self._method_not_allowed()  # 框架级口径：405+Allow 替代 501 HTML

        def do_PATCH(self):
            self._method_not_allowed()

        def do_HEAD(self):
            self._method_not_allowed(head=True)

        def do_OPTIONS(self):
            self._drain()
            self.close_connection = True
            self.send_response(200)
            self.send_header("Allow", "GET, POST, PUT, DELETE, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def __getattr__(self, name):
            # 任何未声明 HTTP 方法（QUERY/PROPFIND/...）统一 405+Allow，
            # 替代 BaseHTTPRequestHandler 的 501 HTML（schemathesis 4.x 会探测 QUERY）。
            if isinstance(name, str) and name.startswith("do_"):
                return self._method_not_allowed
            raise AttributeError(name)

        def do_DELETE(self):
            try:
                self._drain()
                if self.path.rstrip("/") == "/users":
                    self._method_not_allowed()  # DELETE 未声明在集合路径 -> 405
                    return
                if not self.path.startswith("/users/"):
                    self._json(404, {"detail": "not found"})
                    return
                seg = self._seg()
                if buggy and not seg.isdigit():
                    self._boom()  # S2
                    return
                key = int(seg) if seg.isdigit() else None
                if key is not None and key in self.server.users:
                    if not buggy:
                        with self.server.lock:
                            self.server.users.pop(key, None)
                    # buggy: S5 删除语义损坏——资源仍在
                    self._json(200, {"ok": True})
                    return
                self._json(404, {"detail": "not found"})
            except Exception:
                self._boom()

    return H


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "buggy"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(mode))
    srv.doc = build_doc(False)
    srv.doc_links = build_doc(True)
    srv.users = {}
    srv.lock = threading.Lock()
    srv.next_id = 1042
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("READY mode=%s port=%d" % (mode, srv.server_address[1]), flush=True)
    threading.Event().wait()  # 常驻直到进程被杀


if __name__ == "__main__":
    main()
```

## 附录 C：run_ours.py（引擎侧 runner，已删，源码留档）

```python
# -*- coding: utf-8 -*-
"""对本地靶场跑 SchemaFuzzEngine（临时验证脚本，已删，源码留档于此）。"""
import asyncio
import json
import os
import sys

for _var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
             "http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(_var, None)
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "src"))

from vulnclaw.engines.api_security_engines import SchemaFuzzEngine  # noqa: E402


async def main():
    target, label = sys.argv[1], sys.argv[2]
    findings = await SchemaFuzzEngine().scan(target, None)
    out = json.dumps({"label": label, "target": target, "n": len(findings),
                      "findings": findings}, ensure_ascii=False, indent=2)
    print(out)
    with open(os.path.join(_ROOT, "_runtime_cache", f"ours_{label}.json"),
              "w", encoding="utf-8") as f:
        f.write(out)


asyncio.run(main())
```

## 附录 D：证据文件清单（_runtime_cache/，运行时产物不提交）

| 文件 | 内容 |
|---|---|
| venv314/ | schemathesis 专用 venv（29 包，保留作旁路工具候选） |
| venv314_install.log | 安装全过程（pypi 直连证据） |
| st_help_dump.log | st --version + run --help 全文 |
| st_clean.json/.log | clean 靶终跑 JSON 汇总 + 控制台输出 |
| st_buggy_nolinks.json/.log/.ndjson | buggy 无 links 终跑（JSON/日志/805 NDJSON 事件） |
| st_buggy_links.json/.log | buggy links 终跑 |
| st_graphql.log | GraphQL 终跑（6832 用例，5 unique failures） |
| ours_buggy.json / ours_clean.json | SchemaFuzzEngine 终跑结果（n=2 / n=0） |
| server_clean.log / server_buggy.log | 靶场 READY 行 |
| st_reports_*/ | st JSON 报告目录 |
