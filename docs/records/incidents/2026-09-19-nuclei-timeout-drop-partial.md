# 2026-09-19 nuclei 超时路径把已写入的命中一起丢掉

- **原始位置**：
  - `src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:569`（`_parse_nuclei_output` docstring）
  - `src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:788`（`except asyncio.TimeoutError` 分支）
- **结论（半句"为什么"）**：nuclei 的 `-o` 是**增量写** —— 进程被超时杀掉前已命中的结果**就在文件里**；原实现 `except asyncio.TimeoutError: return []` 会把已确认的命中一并丢掉 = **纯漏报，且与模板选择无关**。

## 现象

长目标 / 大模板集场景下 nuclei 跑不完，被外层超时掐断。此时即使它已经命中并写入了若干条结果，平台侧也返回空列表 —— 表现为"这个目标 nuclei 什么都没扫出来"。

## 根因

把"进程没正常退出"等同于"没有结果"。而 nuclei 的输出通道是**边跑边写的文件**，进程非正常终止**不影响**已写入部分的有效性。

## 反例 / 不这么做会怎样

- 为了让 nuclei 跑完而无限放宽超时 ⇒ 单目标拖垮整轮预算（见同文件其它事故：nuclei 超时/卡死是 recon 阶段的主要时间黑洞）；
- 反过来"超时即丢弃" ⇒ 白白浪费已经完成的检测工作量。

## 修法

- 把解析逻辑抽成 `_parse_nuclei_output(output_file)`（原为 `run_nuclei_async` 内联块），超时路径也调它；
- 解析异常一律退化为"返回已解析部分"，绝不抛出；
- 模板 / severity / tags **一律不动**（不漏报、不改误报面），只改"超时后收不收"这一件事；
- 日志显式记录"超时前已写入 N 条命中，已保留（未丢弃）"。

## 为什么这样修

- 用户口径是"优化但**绝不漏报**" ⇒ 只允许在"多收"方向改动，不允许为了省时而收窄模板；
- 抽成函数而不是复制解析代码，避免两条路径的解析口径漂移。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py`：

```python
def _parse_nuclei_output(output_file: str) -> List[Dict]:
    """解析 nuclei `-o`(jsonl) 输出为统一结果列表。

    2026-09-19 抽出（原为 run_nuclei_async 内联块）：目的是让**超时路径也能解析**——
    nuclei 的 `-o` 是**增量写**，进程被超时杀掉前已命中的结果就在文件里；原先
    `except asyncio.TimeoutError: return []` 会把它们一并丢掉 = 纯漏报。
    任何解析异常都退化为"返回已解析部分"，绝不抛出。
    """
```

```python
    except asyncio.TimeoutError:
        # 2026-09-19（用户要求"优化但绝不漏报"）：超时不再直接丢弃结果。
        # nuclei 的 `-o` 是**增量写**——进程被超时杀掉前已命中的结果就在文件里；
        # 原先 `return []` 会把已确认的命中一起丢掉（纯漏报，且与模板选择无关）。
        # 这里改为解析已写入的部分结果；模板/severity/tags 一律不动（不漏报、不改误报面）。
        logger.warning(
            f"🧬 [Nuclei] 进程通信超时 (> {timeout + 30}s)；保留已写入的部分结果"
            f"（-o 为增量写）；cmd={' '.join(cmd)}"
        )
        _partial = _parse_nuclei_output(output_file)
        if _partial:
            logger.warning(f"🧬 [Nuclei] 超时前已写入 {len(_partial)} 条命中，已保留（未丢弃）")
        return _partial
```
