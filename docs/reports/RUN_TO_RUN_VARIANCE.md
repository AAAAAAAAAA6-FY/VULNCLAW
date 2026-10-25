# run-to-run 波动区间（CAP 文档 U3，两轮未答）—— 2026-10-26 首答

> 回答的问题：**同一目标、同一 profile、同一份代码，连扫三轮，检出率/发现集稳定吗？**
> 结论：**不稳定**。三 vulns 极差 **15**（192–207），发现集波动 **38 项**（并集 218 / 交集 180）。
> 根因已定位到具体机制（见 §3），不是"环境抖动"这种不可操作的归因。

## 1. 实验设置

| 项 | 值 |
|---|---|
| 目标 | `http://127.0.0.1:8090`（同一靶场进程，全程未重启） |
| profile | `standard` |
| 代理 | `--no-proxy` |
| 代码 | 同一 commit（`971b19f`），三轮之间零代码改动 |
| 轮次 | 3 轮串行，无其它负载 |
| 墙钟 | 1204s / 1154s / 1187s（极差 50s = 4.2%） |

脚本：`_runtime_cache/tmp/variance_experiment.sh 3`；对比：`variance/compare.py`；
归因：`variance/analyze.py` + `variance/cand_diff.py`。

## 2. 结果

| 轮 | vulns | pending_review | distinct(URL+type) |
|---|---:|---:|---:|
| 01:11:12 | 199 | 231 | 197 |
| 01:31:10 | 192 | 320 | 190 |
| 01:50:54 | 207 | 252 | 205 |

- **vulns 极差 15**（192 ↔ 207），**pending 极差 89**（231 ↔ 320）
- 发现集：**并集 218 / 交集 180 / 波动 38 项**
- 墙钟极差 50s（4.2%）⇒ **耗时本身相当稳，抖的是检出内容**

### 38 个波动项的成因分布

| 成因 | 项数 | 说明 |
|---|---:|---|
| D 核心检出不稳定 | 27 | 真实漏洞族（上传 RCE、SQLi 盲注、SSRF 盲打、XSS 反射）在轮次间进出 |
| B .git 路径组合爆炸 | 6 | 同一文件多个拼接口径（`/.git/config/.git/config` 等） |
| A 一次性票据 | 5 | `api/coupon?code=c_xxxx` 每轮生成的候选码本就不同 |

## 3. 根因：bandit Thompson 采样用**未 seed 的全局 random**

P2-9 的 `replay_record` 留下了每轮的策略快照，三轮**策略配置完全相同**：

```
strategy: {"kind": "bandit", "enabled": true, "influence": 2,
           "state_path": "_runtime_cache/rl_bandit_state.json", "samples": 190}
config  : {"max_size": 2000, "dedup_enable": true, "budget_enabled": false}
```

但 `random_state.fingerprint` 三轮互不相同：

| 轮 | candidate_count | candidate_fingerprint | random_state.fingerprint |
|---|---:|---|---|
| 1 | 157 | `fd6373560af507d2…` | `5d73ead655a1ebf3…` |
| 2 | 157 | `655ead99f5dcb9d6…` | `7c2e26d70ce84967…` |
| 3 | 157 | `784c357bd8e2b842…` | `0c877866f0bc3222…` |

**候选数恒 157，候选集却三轮三个样。** 逐项比对 preview 后定位到两个机制：

### 3.1 优先级抖动（主因，20 / 17 项优先级不同）

`ai/v100/bandit.py:18-19` 的决策式：

```
p ~ Beta(hits+1, fails+1)
offset = round((p-0.5) * 2 * influence)     # influence=2 ⇒ offset ∈ {-2..+2}
priority = clamp(base + offset, 1, 10)
```

`random` 是 **stdlib 全局实例、无独立 seed**（P2-9 已诊断过这一点）⇒
同一个候选组合在每一轮采到不同的 `p` ⇒ `offset` 不同 ⇒ **入队优先级不同**
⇒ 出队顺序不同 ⇒ 预算收紧时**被保留的候选不同**。

实测样例（同 key、不同轮）：

```
http://127.0.0.1:8090/upload : 8 → 9
http://127.0.0.1:8090/log4j2 : 9 → 8
http://127.0.0.1:8090/xss    : 9 → 8
dependency_manifest /composer.json : 8 → 6
dependency_manifest /package.json  : 6 → 9
```

### 3.2 候选集本身也在抖（5 丢 / 5 增）

除优先级外，候选集内容每轮也不同，例如：

```
[-] http://127.0.0.1:8090/cmdi   | param=cmd      （轮 1 有、轮 2 无）
[-] http://127.0.0.1:8090/file   | param=id
[-] shiro_rememberme /shiro/app
[+] http://127.0.0.1:8090/nosql  | param=q
[+] http://127.0.0.1:8090/upload_tmp | param=id
```

⇒ 端点发现/参数挖掘层也存在非确定性（候选来源本身随轮变化）。

## 4. 这对「检出率」口径意味着什么

**单轮检出率没有波动区间，就不能当作可复现的度量对外宣称。**

本轮数据给出的诚实口径：

- 单轮 vulns ∈ [192, 207]，**中位 199**，极差 15（约 ±3.8%）
- 以 (URL, type) 去重后稳定出现的是 **180 项**，另有 **38 项（17.4%）是抖动项**
- 若要报"检出率 100%"，必须同时报"3 轮复现，稳定项 180/218 = 82.6%"
  —— 剩下 17.4% 换一轮就可能没有

**这一条直接修正了上一轮 ACCEPTANCE 报告的口径**：那里写的
「基线 R31 = TP72 / FN0 / 100%」是**单轮读数**，没有波动区间支撑。

## 5. 未做到 / 存疑

1. **轮次只有 3** ⇒ 区间是**下界估计**。要给出置信区间至少需 5-10 轮
   （每轮约 20 分钟 ⇒ 2-3 小时）。本轮 3 轮已足以证明"不稳定"这个定性结论。
2. **没有区分两个抖动源的贡献占比**：3.1（优先级抖动）与 3.2（候选集抖动）
   都实测存在，但各自对最终 38 项波动的贡献未做归因分解。
3. **bandit 的 `samples=190` 是历史累积**（`rl_bandit_state.json` 跨轮持久化）⇒
   三轮的 Beta 先验相同，抖动纯来自采样随机性。**未验证"关掉 bandit 是否消除抖动"** ——
   这是最直接的下一步实验（把 `enabled` 设 false 再跑 3 轮，对比波动项数）。
4. **未跑 `--profile fast` 等其它档位** ⇒ 结论只对 `standard` 成立。

## 6. 建议的下一步（按 ROI）

| # | 动作 | 预期 |
|---|---|---|
| 1 | **关 bandit 复跑 3 轮**（`enabled=false`），对比波动项数 | 若波动项大幅下降 ⇒ 证实 bandit 是主因；这是最有价值的一次对照实验 |
| 2 | 给 bandit 的 `random` **独立实例 + 可注入 seed**，把 seed 写进 replay_record | 同 seed ⇒ 同 offset ⇒ 优先级可复现（P2-9 留痕的真正闭环） |
| 3 | 复现性作为验收项：**任何检出率数字必须附"N 轮复现 + 稳定项/并集"** | 从流程上杜绝单轮读数外宣 |

---

# 追加：A/B 对照实验结果（2026-10-26 03:05，已完成的第 1 项）

关掉 bandit（`RL_BANDIT_ENABLED=false`）复跑 3 轮，与实验组同条件对比：

| 指标 | bandit **ON** | bandit **OFF** | 变化 |
|---|---:|---:|---:|
| vulns 三轮 | 199 / 192 / 207 | 194 / 198 / 196 | — |
| **vulns 极差** | **15** | **4** | **−73%** |
| pending 三轮 | 231 / 320 / 252 | 229 / 235 / 232 | — |
| **pending 极差** | **89** | **6** | **−93%** |
| 并集 / 交集 | 218 / 180 | 207 / 183 | — |
| **波动项** | **38（17.4%）** | **24（11.6%）** | **−5.8pp** |

⇒ **归因成立（量化版）**：bandit 的未 seed 全局 random 是**最大单一抖动源**，
关掉后 vulns 极差从 15 降到 4、pending 极差从 89 降到 6。

## 但还有第二个抖动源：17 项固有抖动

两组**共同**的不稳定项有 **17 个**（与 bandit 无关）：

```
/cmdi            | XSS-反射型(基础script标签)
/sqli?id=%27     | sql_error
/sqli?id=1+AND+1 | sqli_boolean_blind
/ssrf-blind      | SSRF-内网探测
/ssti            | XSS-反射型(基础script标签(混淆))
/xss             | XSS-反射型 / CRLF输入回显
/xss-attr        | XSS-反射型(img事件(混淆))
/xss-filter      | XSS-JS执行(基础script标签)
/nosql?q={"$gt"} | nosql_injection
/sqil?id=probe 等 | missing_security_headers（附带发现）
```

**证据：候选集指纹在对照组里仍互不相同。**

| 轮（bandit=OFF） | candidate_count | candidate_fingerprint |
|---|---:|---|
| 1 | 156 | `cfe6e36b92844dc4…` |
| 2 | 156 | `7771cb9fbc1a4658…` |
| 3 | 156 | `b1d725d7f2c5ebf3…` |

count 稳定（156，比开 bandit 时的 157 少 1 —— 说明 bandit 还影响入队去重），
但**候选集合仍然三轮三个样** ⇒ 端点发现 / 参数挖掘层存在独立的非确定性。

⇒ **关 bandit 能消掉大部分抖动，但消不完。** 剩余 11.6% 的固有抖动源于候选生成层，
需要单独追因（下一步：对候选生成入口做同输入两次构造的指纹对比，定位是哪一类候选在抖）。

## 更新后的口径

- 单轮读数**仍不可外宣**。即便关掉 bandit，也有 11.6% 的发现换一轮就可能没有。
- 若要对报数字：**关 bandit + N 轮复现 + 报"稳定项/并集"**（本轮对照组口径：
  183/207 = **88.4%** 稳定）。
- bandit 作为默认开启的 RL 组件，在**没有 seed** 的情况下让扫描结果不可复现 ——
  这本身是个应当修的产品缺陷（不是实验问题）。

---

# 追加：修复已落地并验证（2026-10-26 04:17，commit `c267ca0`）

## 修法

`ai/v100/bandit.py` 的 Thompson 采样从「全局 `random.betavariate`」改为
**按 (key, hits, fails) 派生确定性子种子**喂实例私有 `random.Random`：

- `_deterministic_beta()`：材料 = `key|hits|fails`（显式 `seed=` 时作前缀混入），
  取 sha256 前 8 字节作子种子 ⇒ **同命中史必然同决策**
- 构造参数 `seed=<int>`：同 seed 可复现、不同 seed 分化（实验/回放用）
- 新增 `self._sampler` 注入点 ⇒ 测试精确控制 p，**不再 monkeypatch 全局 random**
- 全局 random 不再被本模块污染（守卫双断言：源码无 `random.betavariate(` +
  adjust 前后全局 random 状态不变）

## 三组对照（同靶场/同 profile/同 commit，各 3 轮）

| 组 | vulns 极差 | pending 极差 | 波动占比 | 稳定项/并集 |
|---|---:|---:|---:|---:|
| ① bandit ON（修复前） | 15 | 89 | 17.4% | 180/218 = 82.6% |
| ② bandit OFF（对照） | 4 | 6 | 11.6% | 183/207 = 88.4% |
| ③ **bandit ON + 确定性（修复后）** | **4** | **9** | **9.3%** | **186/205 = 90.7%** |

⇒ **修复达到并超过对照组水平，且保住了 bandit 的调度价值**（没有用"关掉"换稳定）。

## 剩余 9.3% 的固有抖动（未修，留给下一步）

修复后候选集指纹**仍互不相同**（count 稳定 157，fp 三轮三个样）⇒
端点发现 / 参数挖掘层存在独立的非确定性，与 bandit 无关。
对照组里两组共同的不稳定项 17 个，主要集中在：

```
/cmdi、/sqli、/ssti、/xss、/xss-attr、/xss-filter 的 XSS/SQLi 反射族
/ssrf-blind  | SSRF-内网探测
/nosql?q={"$gt"} | nosql_injection
```

**下一步**：对候选生成入口做「同输入两次构造」的指纹对比
（`wellknown_probe_candidates()` / `_collect_idor_candidates()` 等纯函数层），
定位是哪一类候选在抖 —— 纯函数层若都稳定，问题在更深的探测/去重环节。

## 最终口径

- **任何检出率数字必须附「N 轮复现 + 稳定项/并集」**，单轮读数不外宣。
- 当前最好口径（bandit ON + 确定性，3 轮）：稳定项 **186/205 = 90.7%**，
  vulns ∈ [195, 199]，pending ∈ [224, 233]。
- 轮次 3 仍是下界；要给出置信区间需 5-10 轮。

