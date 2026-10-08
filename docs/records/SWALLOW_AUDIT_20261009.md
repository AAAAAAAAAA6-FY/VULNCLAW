# 「异常被吞成假绿」核查清单（只读核查，2026-10-09）

- 扫描器：`_runtime_cache/verify/_probe_swallow.py`（AST 判定，全库）
- 探针自检：`_probe_swallow_selfcheck.py` ⇒ **PASS**（能抓到已知的 `_run_case return []`）
- 全库结果：**HIGH=24 / MED=205 / LOW=158**
- 本文只记录**已逐行核实过**的 HIGH（24 条中核了 24 条）

## 判据（三条同时成立才算缺陷）

```
① 代码**声明过**这里应该报错（注释/docstring 承诺了）
② 失败时**没有可见信号**（无 logger，或只有 debug 级）
③ 失败被下游当成「成功且无发现」
```

⚠️ **"except: return []" 本身不是缺陷** —— 24 条 HIGH 里 21 条合规。

---

## 一、需要修的（4 处，按优先级）

> ⚠️ **2026-10-09 DSH 复核补注**：原标题写「3 处」，但本节实列 **4 条**（P1×2 + P2×2）。
> 且 `24 HIGH − 21 合规 = 3` 也覆盖不到第 4 条 ⇒ **三个数字里必有一个是错的**，
> 最可能是 `run_nikto` 后来才补进清单、标题未同步。
> 本文其余数字我已独立复核：探针 `_probe_swallow.py --scope all` 实测
> **`HIGH=24 / MED=205 / LOW=158 / 总=387`**，与上文第 5 行**完全一致** ✅。
> ⇒ 教训：**这份文档的主题正是「计数必须与事实相符」，而它自己的标题没对上正文。**
> ⇒ 建议后续凡「N 处」的写法一律由脚本生成，不手数。

### 🔴 P1 `net_tls_dns_engines.py:681` `_check_zone_transfer`
```python
except Exception:        # T15: 容错路径，单点异常不得中断主流程
    return []           # ⚠️ **零日志**
```
**为什么最严重**：调用方 `:603findings.extend(await self._check_zone_transfer(domain))`
**零兜底、零统计** ⇒ DNS 解析一失败，这个检查**静默消失**，
报告上看不出"没跑"与"跑了没发现"的区别。

### 🔴 P1 `net_tls_dns_engines.py:718` `_check_dnssec`
同上，**零日志**。调用方 `:604` 同样零兜底。

⇒ 这两条与 `failure_rootcause_audit.py:33,38`（2026-10-05 已归档事故）
   「什么都没读到也输出 FINDINGS=0 + exit 0」**完全同型**。

### 🟠 P2 `cve_nuclei.py:116` `run_arjun`
```python
except Exception as e:
    logger.debug(f"Arjun 运行异常: {e}")   # ⚠️ debug 级
    return []
```
同文件 `:791 run_nuclei_async` 用的是 **`logger.warning`** ⇒ **同一文件内不一致**。

### 🟠 P2 `cve_nuclei.py:889` `run_nikto`
```python
logger.debug(f"[Nikto] 运行异常（fail-closed）: {e}")   # ⚠️ debug 级
```
同样问题。

⇒ **修法**（与已修的缺陷 E 同一套，照抄即可）：
   `logger.debug` → `logger.warning`；零日志的两条补 `logger.warning`。

---

## 二、核实为**合规**的（21 条，不必动）

| 文件:行 | 函数 | 为什么合规 |
|---|---|---|
| `core/tool_output_guard.py:68` | `detect_tool_injection` | docstring 明写「检测失败保守放行」= **符合声明的安全取舍** |
| `core_modules/persistence.py:354/357` | `load_latest_checkpoint` | 损坏/过期/版本不兼容**三种情况分别**有 info/warning ⇒ **缺陷 A 的教训已应用** |
| `code/dependency_scanner.py:277/283/293` | `_run_tool` | 非 JSON / 超时 / 未安装**三种各有`logger.warning`** |
| `modules/recon.py:528` | `run_subfinder_async` | 返回码异常 + 异常 各有 warning |
| `modules/recon.py:655/658` | `_collect_subfinder` | 超时 + 异常 各有 warning，措辞明确（"跳过该数据源"） |
| `modules/recon.py:676/679` | `_collect_brute` | 同上 |
| `modules/recon.py:687/690` | `_collect_ct` | 同上 |
| `modules/vuln_scanner/cve_nuclei.py:252` | `run_nuclei_community_line` | `logger.warning` + "fail-closed" 措辞 |
| `modules/vuln_scanner/cve_nuclei.py:791` | `run_nuclei_async` | `logger.warning` + 带 stderr[:300] |
| `modules/vuln_scanner/directory_ffuf.py:242/245` | `run_ffuf_async` | 超时 + 异常 各有 warning + stderr[:300] |
| `engines/base.py:692/739` | `_ai_probe` | `get_llm_client()` 失败 = **可选增强缺失**（`{}` = 无 AI 探针，走内置） |

---

## 三、单独记一笔（**不是缺陷**，但值得统一）

`engines/symbolic_engine.py:176scan` 的 `logger.debug("... fail-closed")`
—— 设计上"引擎绝不把异常抛进任务链"是**对的**，
但**只在 debug 级可见** ⇒ 与缺陷 I 的教训构成对照
（那条正因为改成 `logger.error` 才浮出被吞了半天的 TypeError）。

⇒ 建议统一成 `warning`，但这是**风格统一**，不是缺陷修复。

---

## 四、已修的（别重复劳动）

`scripts/test_coverage_audit.py:54` `_test_funcs`
—— 已是正确形态（`print(file=sys.stderr)` + 注释「不再静默」），
与我修缺陷 E 用的是同一套修法。

## 五、另有一条真缺陷（不在 HIGH 里，MED 级）

`scripts/test_coverage_audit.py:82` `_resolve_imported_str_const`
```python
except Exception:       # 解析失败按无常量处理
    return None         # ⚠️「解析不了」与「没有这个常量」不可区分
```
⇒ 与 `failure_rootcause_audit.py` **同型**，方向是**假绿**。

---

## 复现命令

```bash
./venv/Scripts/python.exe _runtime_cache/verify/_probe_swallow_selfcheck.py
./venv/Scripts/python.exe _runtime_cache/verify/_probe_swallow.py --scope all
```

⚠️ 本轮**只读**，未改仓库任何文件（HEAD = `207aa0d2`）。
修复需等 DSH 宣告解冻。