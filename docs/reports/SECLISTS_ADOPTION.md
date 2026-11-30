# SECLISTS_ADOPTION — SecLists 字典接入报告

> 2026-11-25 · 审计分册三 Top5-2 采纳 · 执行：seclists-wiring（子代理）· 用户已批准
> 写范围：thirdparty/wordlists/** + src/vulnclaw/ 定点 + tests 定点 + 本报告。守卫文件只读未动。

## 1. 结论摘要

- SecLists 三份字典经 gitee 镜像落地 thirdparty/wordlists/seclists/，字节级验真与 inv-knowledge 实测数字吻合（common.txt 38,536B 完全一致）。
- ffuf 目录字典（引擎侧 + AI 侧）由 563 条内置 → **5,101 条** union 词表（内置去重 532 + SecLists 补充 4,569），两消费方口径一致。
- API 端点发现候选由 6 条 → **86 条**（内置 6 + SecLists api-endpoints 80，上限 _SECLISTS_API_MAX=80 控制探测预算）。
- DNS/subdomains 列表（5,000 行）落地并作为 _resolve_wordlist_path 兜底候选；默认部署口径不变。
- 全部相关测试 + 机械守卫（test_tool_wiring_regressions）**全绿**；py_compile 全过。
- 顺带发现并修复：内置 common_dirs 默认表含 **31 条内部重复**（563 raw / 532 unique），AI 侧消费点已与引擎侧对齐去重。

## 2. 下载验真（gitee 镜像 raw 通道）

源：gitee.com/mirrors/SecLists raw/master（updated 2026-11-21）。命令：`curl -fsSL --retry 3`。

| 文件 | 落地路径 | bytes | 非空行 | sha256（前16） |
|---|---|---|---|---|
| common.txt | thirdparty/wordlists/seclists/common.txt | **38,536**（与 lead 实测一致） | **4,752**（与 lead 实测 4,752 行一致） | 47fb86ca6fb3f97e |
| api-endpoints.txt | thirdparty/wordlists/seclists/api-endpoints.txt | 4,523 | **295**（与 lead 实测一致） | 7860e451bec345a0 |
| subdomains-top1million-5000.txt | thirdparty/wordlists/seclists/subdomains-top1million-5000.txt | 30,075 | 5,000 | e331367c140298cb |

验真方式：ls -la（字节）+ wc -l + python splitlines 非空行计数 + sha256sum，三通道互证。内容抽查：common.txt 头部 .bash_history/.bashrc/...、api-endpoints 头部 api/ads、DNS 头部 www/mail/ns2 — 均为 SecLists 正确内容形态。

## 3. 接线设计

### 3.1 新增配置（唯一新增，无死配置）

`settings.py`（紧邻 directory_dict_path）：
```python
seclists_dir: str = Field(str(_PKG_ROOT_DIR / "thirdparty" / "wordlists" / "seclists"), alias="SECLISTS_DIR")
```
三个消费点读取，通过 TestSettingsNoGhost / 死配置守卫（实测全绿）。SECLISTS_DIR 环境变量可覆盖。

### 3.2 决策一：common.txt **补充去重合并（union）**，非替换

决策依据（实测扫描证据，非拍脑袋）：
1. **无测试钉死条数/内容**：grep tests 全量，563 仅出现在 test_ffuf_rate_flag.py 的 _plan_process_timeout **入参**（与词表内容无耦合）；所有 ffuf 测试都 monkeypatch 自带小字典。
2. **替换会丢语义**：内置表含查询后缀形态（`socket.io/?EIO=4`、`wp-admin/admin-ajax.php`）与 actuator 深路径族，SecLists common.txt 并不覆盖。
3. **common_dirs 是多消费共享字段**：recon.py:1098 DNS 爆破降级兜底同源消费——替换会连带改变 DNS 行为；union 在消费点合并，字段本身零污染（test_wellknown_path_probe 的 C 类守卫继续有效）。
4. 合并发生在**消费点**（tools.py / directory_ffuf.py），settings.common_dirs 原值不动 → 新增测试钉死此约束。

### 3.3 决策二：api-endpoints.txt → _discover_api_endpoints；**不接入 arjun**

- `_discover_api_endpoints` 原硬编码 6 条候选（/api、/api/v1、/api/v2、/rest、/v1、/v2），api-endpoints.txt（295 行端点路径）正是其补充；下游 api_urls[:5] 已有消费截断，补充候选上限 80 控制探测预算（最坏 80×3s≈240s，典型 404 秒回）。
- **arjun 明确不接**：cve_nuclei.run_arjun 的 `-w` 是**参数名**字典（arjun 内置参数表），api-endpoints.txt 是**端点路径**字典（行形如 api/ads）——语义不同，硬接会让 arjun 把路径当参数名爆破，属能力退化。arjun 保持内置字典（现状），后续如需升级应取 SecLists `burp-parameter-names.txt`（见 §7）。测试断言核查：run_arjun 相关测试全部 monkeypatch run_arjun 本体或检查日志级别/timeout，无 argv 字典断言。

### 3.4 决策三：DNS 列表 = 落地 + 兜底候选

core/data/subdomains_top5000.txt 是权威默认（smoke 测试钉死 resolved.endswith("subdomains_top5000.txt")）。_resolve_wordlist_path 在 core/data 之后、thirdparty 之前插入 seclists 兜底候选：默认部署零行为变化，core/data 缺失的部署形态获得 5,000 行 SecLists DNS 列表兜底。合并入默认字典会改变 DNS 爆破覆盖且被 BRUTE_LIMIT 截断（收益存疑），列为后续建议。

## 4. 改动清单（定点替换，未整文件重写）

| 文件 | 改动 |
|---|---|
| src/vulnclaw/config/settings.py | +seclists_dir 字段（alias SECLISTS_DIR，默认仓库 thirdparty/wordlists/seclists） |
| src/vulnclaw/ai/tools.py | +_seclists_lines() 辅助；_ffuf_wordlist() 内置表去重后增量合并 common.txt；docstring 更新；失败回退仅内置 |
| src/vulnclaw/modules/vuln_scanner/directory_ffuf.py | +_merge_seclists_common() 模块级辅助；run_ffuf_async 词表构建一行接入；失败回退原样 |
| src/vulnclaw/engines/api_security_engines.py | +import os；+_SECLISTS_API_MAX=80；_discover_api_endpoints 合并 api-endpoints.txt（去重/上限/注释说明 arjun 语义边界）；失败回退原 6 条 |
| src/vulnclaw/modules/recon.py | _resolve_wordlist_path subdomains_top5000.txt 分支 +1 兜底候选 |
| tests/test_ffuf_rate_flag.py | capture fixture +1 行 seclists_dir 隔离 |
| tests/test_ffuf_cache_key.py | _install_fake fixture +1 行 seclists_dir 隔离 |
| tests/test_seclists_wiring.py | **新增** 10 个守卫用例（见 §5） |

CRLF/LF：tools.py、engines、两个测试文件为 CRLF（锚点含 \r\n）；settings/directory_ffuf/recon 为 LF。全部经 ops_edit_file revision-CAS 定点替换。

## 5. 测试影响面（合规更新清单）

### 5.1 修改的既有断言/fixture（2 处，均为隔离性修正，语义不变）

1. **tests/test_ffuf_rate_flag.py::capture fixture**：+`monkeypatch.setattr(settings, "seclists_dir", "", raising=False)`。理由：test_run_tool_gets_process_budget 钉死「5 条 @2rps → 34s 预算」口径，union 后真实仓库字典会把 dict_len 抬到 5,101 使预算变 600——不隔离则该口径断言失效。隔离后测试语义（预算=est×1.25+30）原样保留，且测试不再依赖 thirdparty 磁盘状态。
2. **tests/test_ffuf_cache_key.py::_install_fake**：+同款隔离行。理由：_expected_key 按 _WORDLIST_A（5 条）复算 wl_hash，union 后实际 key 用合并表——不隔离则换字典必 miss 的核心断言全部错位。隔离后缓存契约测试语义原样。

未改任何断言数值；未触碰守卫文件（test_tool_wiring_regressions.py / test_engine_emitter_guard.py 等只读，实测全绿）。

### 5.2 新增守卫 tests/test_seclists_wiring.py（10 用例，全离线）

- 字段声明与默认值；AI 侧 union（顺序：内置在前、SecLists 去重在后）与文件缺失回退；引擎侧 merge/回退/空配置；**common_dirs 字段零污染**（C 类守卫同型防线）；API 端点 union（7=6+1 去重）/上限（86=6+80）/缺失回退；resolver 默认口径不变；仓库字典落地行数（skipif 条件化，不依赖磁盘状态也全绿）。

## 6. 覆盖提升量化（实跑证据）

| 维度 | 接入前 | 接入后 | 证据 |
|---|---|---|---|
| ffuf 目录字典（引擎侧） | 563（unique 532） | **5,101** | wirecheck 实跑 `directory_ffuf merged wordlist = 5101` |
| ffuf 字典（AI 侧 _ffuf_wordlist） | 563 | **5,101**（两侧口径一致） | 实跑 `real-run words = 5101` |
| SecLists 贡献 | — | +4,569（4,752 行中 183 与内置重复，31 为内置内部重复） | union 数学互证 |
| API 端点候选 | 6 | **86**（上限 80） | wirecheck 实跑 |
| DNS 兜底字典 | 无 | 5,000 行（仅 core/data 缺失时生效） | _resolve_wordlist_path 候选序 |

覆盖倍数：目录字典 532→5,101 ≈ **9.6×**；API 端点候选 6→86 ≈ **14.3×**。

## 7. 运行时影响与风险披露

- **ffuf 时长**：词表 9.6×，@2rps 理论 ≈ 42 分钟/目标；`_plan_process_timeout` 按词表长度动态收紧进程预算（原机制，未改），增量缓存（跳过已发现）与 ffuf 内容 hash 缓存 key（自动失效旧缓存）均为既有机制，天然兼容。
- **内置表 31 条内部重复**（563 raw / 532 unique）为本次实测新发现：AI 侧消费点已与引擎侧对齐去重（ffuf 重复词=重复请求，纯浪费）；recon DNS 兜底消费点本就 dict.fromkeys 去重，无需改。
- **api_security 引擎探测预算**：+80 候选 GET（timeout=3s 串行），典型目标秒级 404 回；上限常量可后续配置化。
- **hermeticity**：三个消费点文件缺失/读取失败一律回退「仅内置」，新测试全部离线自备字典；thirdparty 为 gitignore 目录，干净检出下测试仍全绿（skipif 条件化）。
- **未接入**：arjun 参数字典（需 burp-parameter-names.txt，属行为变更需单独评审）、api-endpoints 全量 295 条解 cap、DNS 列表合并进默认字典——均已给出建议与理由，未擅动。

## 8. 验收证据汇总（命令 + 输出）

```text
# 下载验真
$ curl -fsSL ... gitee raw ×3; ls -la/wc -l/sha256sum
common.txt 38536B / 4752 行（lead 实测吻合）; api-endpoints 4523B / 295 行; DNS 30075B / 5000 行

# py_compile（7 个改动文件 + 新测试）
$ ./venv/Scripts/python.exe -m py_compile src/... tests/...
PYCOMPILE_OK / COMPILE_OK

# 实跑接线（临时脚本 _runtime_cache/，用完即删）
built-in common_dirs raw = 563 unique = 532
ai/tools._ffuf_wordlist() real-run words = 5101
directory_ffuf merged wordlist = 5101
api-endpoints candidates = 86 (builtin 6 + extra 80, cap 80)

# 测试（venv/Scripts/python.exe -m pytest -q --tb=short）
tests/test_seclists_wiring.py + test_ffuf_rate_flag.py + test_ffuf_cache_key.py + test_wellknown_path_probe.py
→ 51 passed（修一条自建用例断言口径后全绿）
tests/test_seclists_wiring.py + tests/test_tool_wiring_regressions.py（守卫，只读验证）
→ 94 passed, EXIT=0
tests/test_seclists_wiring.py + test_ffuf_rate_flag.py + test_ffuf_cache_key.py（对齐去重后复跑）
→ 32 passed, EXIT=0
```

## 9. 后续建议（未执行，供 lead 裁决）

1. SecLists `burp-parameter-names.txt` → mine_params/_PARAM_WORDLIST 与 arjun `-w`（参数名语义，正确消费点；arjun -w 为替换语义，需合并文件方案评审）。
2. `_SECLISTS_API_MAX` 配置化（settings 字段）+ api-endpoints 全量 295 条解 cap 的预算评估。
3. DNS：合并 subdomains-top1million-5000 进默认字典需同步上调 BRUTE_LIMIT 口径，另立任务。
4. 内置 common_dirs 默认表的 31 条内部重复可在源头清理（settings.py default_factory），另行评审（涉及 563 注释口径）。
5. .codebuddy/memory 当日日志按约定由 lead 追加（本子代理写范围不含 .codebuddy/）。
