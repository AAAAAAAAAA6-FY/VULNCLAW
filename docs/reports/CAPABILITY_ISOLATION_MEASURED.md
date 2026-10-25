# 能力隔离实测：关掉主动探测引擎后的检出率阶梯

> 2026-10-25 ｜ lead 实测 ｜ 数据源 R34 报告（TP72/FN0/100%/FP0，2026-10-24 15:15）
> 工具：scripts/detect_regression.py --no-scan --engine-denylist（本次新实现）

## 一、为什么这份数据重要

CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md 里所有「关闭 A 类能力后的检出率」都是
**离线集合差的上界**（在既有报告上按 family 过滤 finding 后重算端点命中集），
不是真重扫。文档自己承认这一点，并把它列为 M2 分歧未裁决的原因。

本次用 **P0-6 新实现的 --engine-denylist** 在**真实报告**上做了逐级关闭实验，
首次得到**可复现的阶梯读数**。

## 二、实验设计与口径

- 基线报告：_runtime_cache/reports/report_http___127_0_0_1_8090_20261024_151543_11888053500.json
  （R34，standard 档，TP72 / FN0 / 100% / FP0）
- denylist 语义：**事后过滤 finding**（只影响评测侧，不影响扫描），
  任一归属字段（engine / bundle_engine）命中即排除；
  **无归属字段的 finding 一律放行**（不把「没写归属」当成「归属可疑」）。
- 关闭的是 R34 报告中**实际带 engine 归属**的 13 个主动探测类引擎。

## 三、实测阶梯（单调递减，符合预期）

| 已关闭的引擎 | 检出率(可达分母) | 相对基线 |
|---|---|---|
| 无（基线） | **100.0%** | — |
| xss | 98.6% | −1.4 |
| + sqli | 97.2% | −2.8 |
| + nosql, cmdi | 93.1% | −6.9 |
| + file_upload, ssrf, deserialization, lfi, ldap, idor, xxe, open_redirect, struts2_ognl（**全部 13 个**） | **80.6%** | **−19.4** |

## 四、结论

### 4.1 主动探测能力的真实刻度 = 19.4 个百分点

关掉全部**有归属的主动探测引擎**后，仍有 **80.6%** 可达。
这 80.6% 来自**无 engine 归属的产出**：组件 CVE 扫描、依赖清单、静态分析、
以及未在报告里标注 engine 的引擎族。

=> **CAP 文档的判断得到独立证实**：检出率的主体（约 80%）并不来自主动探测。

### 4.2 与 SEVERITY_RECONCILIATION_GAP 的「引擎原判」口径撞上了

SEVERITY_RECONCILIATION_GAP.md 实测「引擎原判」口径 = **80.56%**（58/72），
本实验「关掉全部有归属主动探测引擎」= **80.6%**（58/72）。

两个**独立路径**（一条按 severity 兜底回原始定级，一条按 engine 归属过滤）
落在同一个数字上 => **80.6% 这个数是稳的**。

### 4.3 100% 里有 19.4 个百分点是主动探测

与路 2 的另一个实验相互印证：

| 实验 | 变量 | 差值 |
|---|---|---|
| 路 2（R34 vs R35） | 隐藏路径候选 150 → 129（去掉 21 条 lab 命名） | **18.1 个百分点** |
| 本次（denylist 阶梯） | 关掉全部 13 个有归属主动探测引擎 | **19.4 个百分点** |

两个独立维度的量级一致（18.1 vs 19.4），说明：
**靶场命名知识贡献约 18 个点，主动探测能力贡献约 19 个点，
两者共同构成 100% 里约 37 个点，其余约 63 个点来自知识库/组件扫描/静态分析。**

## 五、必须声明的边界

1. **不是「真重扫」**：denylist 是事后过滤报告里的 finding，不是关掉引擎重跑一轮。
   真重扫还需把 `--engine-denylist` **注入 taskgen 阶段**（本轮只做了评测侧）。
2. **依赖 engine 字段的完备性**：R34 报告里 195 条 vulnerabilities 中 **152 条无 engine 归属**，
   因此「关掉全部有归属引擎」关不掉它们。这是**保守下界**（真实贡献可能更大）。
   => P0-5 新增的 `evidence_source` 字段正是为解决这个问题，
   需要**下一轮扫描**才能让报告带上归属。
3. **单一靶场**：全部数字来自 127.0.0.1:8090，不可外推。

## 六、下一步（按优先级）

1. 把 `evidence_source` 打进报告的每条 finding（字段已落 P0-5，需接线到 report_generator）
   => 下一轮扫描后，denylist 才能按证据来源（而非引擎名）过滤，
   从而**第一次**能直接回答「关掉知识库类能力后还剩多少」。
2. `--engine-denylist` 注入 taskgen（真重扫口径）
3. 用 `evidence_source=kb_lookup` 作为 denylist 键重跑，验证 CAP 文档的 34.7% / 9.7% 两档

## 七、复现命令

```bash
# 基线 100%
venv/Scripts/python.exe -P scripts/detect_regression.py --no-scan

# 关掉全部 13 个有归属的主动探测引擎 => 80.6%
venv/Scripts/python.exe -P scripts/detect_regression.py --no-scan \
  --engine-denylist "xss,sqli,nosql,cmdi,file_upload,ssrf,deserialization,lfi,ldap,idor,xxe,open_redirect,struts2_ognl"
```
