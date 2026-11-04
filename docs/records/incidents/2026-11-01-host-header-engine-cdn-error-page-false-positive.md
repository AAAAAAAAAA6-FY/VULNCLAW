# 事故档案：HostHeaderEngine 把 CDN 错误页回显当成 Host 头反射（真实站点首测 FP）

- **日期**：2026-11-01
- **发现方式**：首次**真实站点**误报实测（此前全部 FP 结论只来自离线 fixture）
- **影响**：真实目标路径下 `Host 头反射`(High) 与 `Host 头缓存投毒（潜在）`(Medium) 两类**假阳性**；
  `虚拟主机发现`(Info) 在"任意 Host 返同一页"的目标上可整批误报（本例侥幸未触发）
- **状态**：已修（判据 + 守卫 + 复测归零）

---

## 1. 症状

对 `http://example.com`（IANA 保留示例域、静态页、无任何漏洞）执行引擎线真实评测：

```powershell
$env:ALLOWED_SCOPE="example.com"
.\venv\Scripts\python.exe -X utf8 scripts\eval_prf.py --target http://example.com `
    --line engine --authorized --no-proxy
```

结果 `命中 1 条`。真实目标模式无真值表、不产出 P/R/F1（`scripts/eval_prf.py:935-995 _run_live`），
唯一可闭环断言是「真实无洞目标应为 0 命中」⇒ 这 1 条命中本身即 FP 证据。

归因探针（逐引擎复刻 `_engine_any_hit` 的 `check()` / `scan()` 两条路径）锁定唯一强命中引擎：

```
vulnclaw.engines.http_engines.HostHeaderEngine
  {"type": "Host 头反射", "severity": "High",
   "evidence": "Host 头值 \"reflection-test-123456.com\" 在响应中反射"}
  {"type": "Host 头缓存投毒（潜在）", "severity": "Medium",
   "cache_control": "private, max-age=0, no-store, no-cache, must-revalidate, ..."}
```

## 2. 根因（三层，全部是判据缺陷，不是"目标特殊"）

### 2.1 把「边缘错误页回显主机名」当成「应用反射 Host 头」

给 `HostHeaderEngine.async_get` 打补丁记录全部 45 次探针：目标在 Cloudflare 后面，非法 Host 一律返回
边缘错误页（`409` / `403` / `530`），**而错误页正文里回显了注入的 Host 名**：

| 探针 Host | 状态 | 长度 | 正文 |
|---|---|---|---|
| `reflection-test-123456.com` | 409 | 7907 | Cloudflare 错误页，回显 host |
| `admin.example.com` | 530 | 8248 | `<title>Origin DNS error \| admin.example.com \| Cloudflare</title>` |
| `localhost` | 403 | 7936 | Cloudflare 拒绝页 |

`_is_host_reflected(text, host)` 只做纯子串匹配（含 `host.replace('.', '%2e')` 变体）⇒ 命中即 High。
**在文本层面「应用反射」与「CDN 回显」不可区分**。

### 2.2 缓存投毒判据把 `max-age=0` / `no-store` 当成可缓存

旧判据 `if 'public' in cc or 'max-age' in cc` 只做子串匹配。Cloudflare 默认响应头
`private, max-age=0, no-store, no-cache, must-revalidate` 含 `max-age` ⇒ 直接判 Medium。
`max-age=0` 语义是"立即过期"，`no-store` 语义是"不得存储"——两者都是**反证**。

### 2.3 虚拟主机判据不比对基线

旧判据 `status == 200 and len(text) > 100` 且正文不含 `Not Found` / `404` 即报「虚拟主机可访问」。
对"任意 Host 都返回同一份默认页"的目标，30 个 `VIRTUAL_HOSTS` 会**全部误报**。

附带发现的**放大器**：`.env` 里 `HTTP_DEDUP_ENABLED=true` 时，换 Host 头的探针会被请求级去重
（`core/utils.py:1635 _req_dedup_key` 只把 Cookie 入 key、不含 Host）回放成早期裸 GET 的响应 ——
实测 30 条 vhost finding 的 `content_length` 全是 **577**（= 默认页长度），Host 头根本没生效。
这次 409≠200 让 vhost 分支侥幸没报，但缓存投毒/反射两条被去重放大成了"稳定复现的假漏洞"。

## 3. 修法（`src/vulnclaw/engines/http_engines.py`，`class HostHeaderEngine`）

1. **新增 `_looks_like_upstream_error_page(status, text)`**（静态判据）
   - `status >= 500` ⇒ 真
   - 正文含 `origin dns error` / `error code:` / `cf-ray` / `cloudflare ray id` / `bad request syntax` /
     `invalid host header` / `unsupported protocol` / `the requested url was rejected` /
     `no required ssl certificate` / `request blocked` 任一 ⇒ 真
   - `status >= 400` 且正文含 `cloudflare` ⇒ 真
2. **新增模块级 `is_shared_cacheable(cache_control)`**（全仓唯一「共享可缓存」判据入口）
   - 否决词优先：`no-store` / `private` / `must-revalidate` / `no-cache` 任一出现 ⇒ 假
   - `public` ⇒ 真
   - `s-maxage` / `max-age` 取值必须 **> 0** 才算真
   - `HostHeaderEngine._is_shared_cacheable` 只做委托；**同类子串判据一并统一**：
     `CachePoisoningEngine._analyze_cache_headers`（两处 `public`/`max-age` 子串判定）与
     `CachePoisoningEngine._test_cache_key_pollution`（缓存键污染-可缓存参数）、
     `http_advanced_engines.WebCacheDeceptionEngine._cache_evidence`
     （旧 `"public" in cc and "no-cache" not in cc and "no-store" not in cc` 漏 `private`/`must-revalidate`）
     —— 同一份响应头曾被 4 处判出互相矛盾的结论。
3. **`_test_host_reflection`** 重构为 `probes` 元组循环（`X-Forwarded-Host` / `Host`），
   每轮先过上游错误页闸再判反射；evidence 串保持 `Host 头值 "..." 在响应中反射`（fixture 契约不变）。
4. **`_test_cache_poisoning`** 判定改 `_is_shared_cacheable()`；
   **`_test_password_reset_bypass`(6 路径) / `_test_cache_poisoning`(2 探针) / `_probe_virtual_hosts`(基线+30 探针)**
   全部补 `no_dedup=True` —— 换 Host 头必须绕过请求级去重。
5. **`_probe_virtual_hosts`** 先取不带注入 Host 的基线，`text.strip() == baseline_text.strip()` ⇒ 跳过
   （与默认站点同文 = 兜底页，不是"发现的虚拟主机"）；`_test_single_host` 与 vhost 探针都过上游错误页闸。

## 4. 顺带修掉的两个口径缺陷

- `scripts/eval_prf.py::_strong_hit()`：type 保底档让 `severity: Info` 的「虚拟主机发现」
  （type 不含弱词表）也算强命中，与同函数「Info 档不算命中」自相矛盾。
  改为**显式给了可识别 severity 就以引擎自评为准**，只有 severity 缺失/无法识别才走 `_WEAK_TYPE_RE` 兜底。
- `scripts/benchmark.py` 与 `scripts/fixture_health_check.py` 对 `requires_danger_level` 口径分裂：
  体检脚本走 `core/tool_registry.is_danger_allowed()` 记 `GATED(danger)`「不判好坏」，
  基准脚本完全不认该字段 ⇒ `llm_agent_injection::kb_unauth_write_accepted` 被算 **FN**
  （`write_level_not_allowed` 是**正确行为**），基线被永久污染成 TP 2→1 / FN 0→1。
  已给 benchmark 加 `_danger_allowed()`（复用同一入口、fail-closed）+ `SKIP` 判定 + 汇总 SKIP 列
  + 比率分母剔除 SKIP + `FIXTURE_GATED` 指标。

## 5. 验证

| 项 | 结果 |
|---|---|
| 真实站点复测（`example.com`，同命令） | **命中 0 条**（1 → 0），耗时 862.6s（去重关闭后真发请求 + interactsh 两次 8s 超时） |
| `pytest tests/test_engine_adversarial.py -k "host_header"` | EXIT=0，3 passed（含 2 条新增 FP 守卫） |
| `python scripts/benchmark.py --save` | `368 TP / 25 FN / 0 FP / 189 TN / 1 SKIP`，`FIXTURE_DETECTION_RATE=0.9364`、`FIXTURE_FALSE_RATE=0.0000`、`FIXTURE_GATED=1` |
| `python scripts/fixture_health_check.py` | `FIXTURE_CASES=583 POSITIVE=394 NEGATIVE=189 BAD=0 ORACLE_COVERED=46 GATED=1` |
| host_header fixture 逐 case | 5 正例全 TP、`host_header_negative` TN、vhost 正例在分支响应下仍 TP |
| 缓存类 fixture 逐 case（口径统一后复跑） | `cache_control_public` TP(Medium)、`cache_control_no_store` TN、`cache_poison_positive_cacheable_*` TP(Medium)、`cache_poison_positive_vary_host` TP(Low)、`cache_poison_positive_key_pollution*` TP(Medium/High)、`web_cache_deception::cache_deception_denied` TN |
| `is_shared_cacheable` 真值表 | `public, max-age=60`→True；`private, max-age=0, no-store, no-cache, must-revalidate`→**False**；`max-age=3600`→True；`no-cache`→False；`public, no-store`→**False**；``→False；`max-age=0`→**False**；`s-maxage=120`→True（8/8 符合预期） |

新增回归守卫（`tests/test_engine_adversarial.py`）：

- `test_host_header_no_fp_on_upstream_error_page`：靶场 `/p1/cdn-host-error` 返回 **409 + Cloudflare 错误页
  且正文回显注入 Host** ⇒ 断言 0 finding。
- `test_host_header_no_fp_on_no_store_cache`：靶场 `/p1/no-store-cache` 返回
  `Cache-Control: private, max-age=0, no-store, no-cache, must-revalidate` ⇒ 断言 0 finding。

`tests/fixtures/engines/host_header.yaml` 的 vhost 正例改为**分支响应**
（`when: header:Host=admin.127.0.0.1:8080` → 内部页；无条件兜底 → 默认页），
否则新增的「与基线同文即跳过」判据会把它判负。

## 6. 未验证项（如实标注）

- **OOB 类检出能力**：本机连不上境外 interactsh（`interactsh-client 超时 (8s)`、
  `[OOB] interactsh 注册未取到域名 rc=-1`、`[ToolGov] interactsh-client 连续失败 243 次，降级 600s`），
  所有依赖 OOB 回连的引擎在真实目标上**无法验证**。
- 只测了 1 个真实目标（`example.com`）。「零误报」结论范围仅限该目标 + 本次判据，
  不代表所有真实站点（尤其是**自建反代 + 未配置错误页**的目标，其特征串可能与本案不同）。

## 7. 教训

1. **"离线 fixture 全绿"证明不了"真实站点零误报"**。fixture 的 mock 忽略请求头、按 URL 子串返回固定
   body —— 所有 Host 头 / 认证头 / 条件响应类判据在离线路径上都是**失真**的。
2. 判据里出现 `'max-age' in cc` 这种子串匹配，等于把 `max-age=0` 当成可缓存。
   安全判据必须**按语义取值**（否决词优先 + 数值判 `> 0`）。
3. 响应体出现攻击串 ≠ 应用反射了它。CDN / 反向代理 / 错误页 / WAF 页面都会回显 Host 名，
   必须叠加**状态码档位 + 边缘错误页特征串**才能区分「应用层缺陷」与「网络层回显」。
4. 同一份 fixture 被两个脚本用两套口径判，迟早产出一条永久的假红或假绿。
   口径只能有一个入口（`core.tool_registry.is_danger_allowed`），第二个脚本必须复用而非重写。
5. 「请求级去重」对**头部变异类**探针是隐性毒药：去重键不含变异的头，探针会被回放成基线响应，
   结果是"看起来稳定复现"的假漏洞。变异探测一律 `no_dedup=True`。
