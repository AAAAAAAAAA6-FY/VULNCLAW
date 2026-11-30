# Top5 接线一：三专业库接入引擎（ADOPTION_WIRING_LIBS · 2026-11-25）

> 依据：`docs/reports/ADOPTION_INV_ENGINES.md` Top5 清单 #1/#2/#4（P0/P1 可立即抄）。
> 本报告由 adopt-libs-wiring 子代理产出；写范围 = 三个引擎文件 + tests 定点补 + 本报告。

## 1. PyJWT 2.15.1 → `src/vulnclaw/engines/auth_token_engines.py` JWTEngine（P0）

改动（7 处定点）：
- 新增 `_get_jwt_lib()` / `_parse_jwt_claims()`：JWT 头/载荷解析改由 PyJWT 承担（`get_unverified_header` + `decode(options={verify_signature: False,...})`）；PyJWT 缺失或拒解析时回落原手搓 base64url 路径（检测面不减）。
- 新增 `_pyjwt_claim_verdicts()`：exp 过期（`ExpiredSignatureError`）与 **nbf 未生效（`ImmatureSignatureError`，新增检测面）** 判定由 PyJWT claim 校验承担；异常回落手搓时间比较。
- `alg: none` 判定：PyJWT 解析层结构确认 + 签名段为空。实测口径：**PyJWT 2.15 验签层硬拒绝 none（InvalidSignatureError，即便 `algorithms=['none']`）**，故 none 的服务端可接受性仍由 scan() 主动伪造路径实证（不变）。
- kid 注入：保留路径/命令注入字符串判定，**新增「KID 即密钥」判定**（PyJWT 用 kid 字节作 HMAC 密钥验签通过 ⇒ Critical 实锤，弱实现以 kid 直接取钥的真实弱实践）。
- jwk 自包含注入：**新增 PyJWT 内嵌密钥验签确认**（RSAAlgorithm/ECAlgorithm/OKPAlgorithm.from_jwk + decode ⇒ evidence 追加「实锤」）。
- finding schema 不变（type/severity/detail/evidence/exploit 同键）；70 弱密钥表 HS 暴力路径**完全不变**（`_try_weak_secret` PyJWT 路径 + `_jwt_crack` 纯标准库路径——后者被 `test_scan_path_crack_covers_whole_dictionary` 焊死为不依赖 PyJWT）。
- emitter：本次改动 0 个 `findings.append`（账本 18 不变）。

## 2. websockets 15.0.1 → `src/vulnclaw/engines/websocket_security.py`（P0）

改动（4 处定点）：
- `_probe_ws_endpoint` / `_probe_cleartext`：RFC6455 握手改由 websockets 库客户端承担（`connect(origin=…, open_timeout=4)`，101 与 Sec-WebSocket-Accept 由库内校验；响应头/状态取自 `conn.response`——15.0.1 实测无 `response_headers` 属性）。库路径失败（非 WS 端点/连接拒绝/库缺失）⇒ 回落原 HTTP 层升级探测保底（探测语义保持，检测面不减）。
- 库路径 finding 内联构造（不走 `_build_finding` 的 accept 复核分支）：库已验签通过，且引擎本地 sec_key 与服务端算 Accept 所用密钥（库内部生成）不是同一把，复核必然假阳性——smoke 实测抓到并修正。
- `_test_message_layer_injection`：aiohttp `ws_connect` 换为 websockets 库客户端（send/recv 即帧层语义），session 参数保留兼容调用方签名。
- fail-closed 实证：死端口/HTTP200 目标零产出（`ConnectionRefusedError`/`InvalidMessage` → 回落 → 无 finding）；CSWSH/明文降级/消息回显三类 finding 语义与字段保持。
- emitter：`findings.append` 存量 5 不变（库路径经既有 append 点发射）。

## 3. sslyze 6.3.1（nassl 5.4.0，pip install 实测）→ `src/vulnclaw/engines/net_tls_dns_engines.py` TlsSecurityEngine（P1）

改动（4 处定点）：
- 模块级软依赖 `SSLYZE_AVAILABLE`（镜像 dnspython 既有模式）；`SSLYZE_SCAN_TIMEOUT=25`。
- 新增 `_classify_weak_suite()`：弱套件名精确特征表（NULL/EXP-/EXPORT/ADH-/AECDH-/ANON=Critical；RC4/DES-CBC3/3DES/DES-CBC/IDEA/SEED/MD5=Medium；兼容 OpenSSL 与 IANA 双命名）。
- 新增 `_enumerate_weak_suites()`：`Scanner.queue_scans` + `scan_commands={cipher_suites 六命令族}` 逐协议真实握手。**sslyze 6.3.1 实测：`scan_result.<proto>_cipher_suites` 为 ScanCommandAttempt 包装，结果在 `attempt.result.accepted_cipher_suites`；`suite.protocol_version` 为空 ⇒ 版本由结果字段名映射**（`_SSLYZE_SUITE_FIELDS`）。单协议握手失败跳过不影响其余协议；阻塞 API 放线程池 + 硬超时。
- `tls_weak_cipher` 主判定改为精确枚举驱动：**检测面只增**——覆盖「协商套件安全但可被降级到弱套件」。端到端实证：本地服务器协商 TLS_AES_256_GCM_SHA384（安全），枚举出 7 个被接受的 NULL/anon 弱套件 ⇒ `tls_weak_cipher` High 照常发射。sslyze 缺失/失败/超时/死目标 ⇒ 回落协商套件关键词分类（原分类逻辑原样保留在 else 分支，既有桩测试语义不变）。finding type/title/severity 档位映射不变。
- **nuclei 模式C 背书机制原样未动**：`_apply_tool_backing`、`NUCLEI_TEMPLATE_IDS`、`("ssl", "severity:low")`、`findings = self._apply_tool_backing(findings, target)` 调用行一字未改（tests/test_tool_first_engine.py 四条源码级断言全过）。
- **emitter 纪律（lead 告警已修复）**：首版枚举/回落两分支各一个 append（账本 16→17 越线）；修复为**单发射点收口**——两分支各自构造局部容器 `_weak_finding`，共用既有 append 点发射（net_tls_dns_engines.py:226-260，单 append 在 :260）。`tests/test_engine_emitter_guard.py::test_whitelist_baseline_not_growing` 复跑绿，AST 口径账本 16 恢复。

依赖注意（如实登记，处置留给 lead）：
- `pip install sslyze==6.3.1` 成功（nassl-5.4.0 / tls-parser-2.0.2 / cryptography 钉到 46.0.7）。pyproject 直依赖 pin `cryptography>=42.0` 仍满足；pip 报 pyopenssl 26.4.0 / service-identity 26.1.0 元数据冲突（需 cryptography>=49/>=47）。src 内 pyopenssl / service_identity / twisted 引用数为 0，项目运行时无影响。
- **pyproject 尚未登记 sslyze**（full extras）：与 2026-10-06 PyJWT 静默失能事故同类风险——未装即 `SSLYZE_AVAILABLE=False` 回落关键词分类（能力降档不报错）。写范围所限未改 pyproject，建议 lead 在 full 段补 `sslyze==6.3.1`。
- 环境坑：pip 首次构建 sslyze wheel 失败于缓存目录 WinError 5（拒绝访问），`--no-cache-dir` 重试成功。

## 4. lane 基线（engine_baseline）

- 命令：`venv/Scripts/python.exe scripts/engine_baseline.py --engines jwt,websocket_security,tls_security`，输出 JSON：`_runtime_cache/engine_baseline_20261125_001556.json`。
- 三引擎均不在 `ENGINE_TARGETS` ⇒ 状态 `unknown`（基线脚本既有口径，非本次改动造成；SUMMARY engines=3 tp_engines=0）。
- **共享文件覆盖如实报告**：`docs/reports/ENGINE_DETECTION_BASELINE.md` 被 lane 重写为仅含 3 行 unknown 的表（脚本 `md_path.write_text` 全量覆盖语义）。按分工 lead 在里程碑统一重生成全量基线。

## 5. emitter 纪律（AST 口径，tests/test_engine_emitter_guard.py 通过）

| 文件 | 账本 | 实测 | 结论 |
|---|---:|---:|---|
| auth_token_engines.py | 18 | 18 | 不增 ✓ |
| websocket_security.py | 5 | 5 | 不增 ✓ |
| net_tls_dns_engines.py | 16 | 16 | 不增 ✓（告警 17 已收口修复） |

## 6. 验收证据

- pip show：PyJWT 2.15.1 / websockets 15.0.1 / sslyze 6.3.1 / nassl 5.4.0（venv 内）。
- py_compile：三个引擎文件 + 两个测试文件全部通过（PY_COMPILE_ALL_OK）。
- 测试：tests/test_jwt_weak_secret.py 全过（含新增 4 条 PyJWT 接线测试）；tests/test_engines_offline_oracle.py 全过（含新增 TestWebSocketSecurity 2 条 + TestTlsSecuritySslyze 3 条）；tests/test_engine_emitter_guard.py / test_tool_first_engine.py / test_severity_hygiene.py 全过（131 条）；lab 实测批（websocket_security_smoke / tls_security_no_finding_on_plain_http / ws_fail_closed）3 条全过。
- 端到端 smoke：JWT 五类判定（alg none / kid 即密钥 / 过期 / nbf / 弱密钥）全中；WS CSWSH+回显+fail-closed 全过（进程内真实 websockets 服务器）；TLS 弱套件枚举→tls_weak_cipher High 全链路命中（本地 NULL 套件服务器，枚举耗时 2.3s < 25s 上限）。
- 写范围自查：本任务实际写入 = 3 个引擎文件 + 2 个测试文件 + 本报告；git status 中其余 M 文件为并行代理/lead 的共享工作区改动，与本任务无关。
- 守卫文件只读未动；临时脚本已清理（probe/smoke/manifest/apply 等共 14 个，_runtime_cache/tmp）。