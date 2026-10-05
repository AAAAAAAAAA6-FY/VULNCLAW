# 2026-09-17 工具旗标 / 解析与真实 CLI 语义不符（recon 接线修正）

- **原始位置**：
  - `src/vulnclaw/modules/recon.py:984`（`nmap -oG -` 端口解析）
  - `src/vulnclaw/modules/recon.py:2048`（`_file_ffuzz` / fff）
  - `src/vulnclaw/modules/recon.py:2118`（`_unfurl_stats` / unfurl）
  - `src/vulnclaw/modules/recon.py:2144`（`_dedup_with_anew` / anew）
- **结论（半句"为什么"）**：工具是"照着想象接线"的 —— 旗标/模式名/输出格式**没有对着 `-h` 和真实输出核过**，于是四条线**看似在跑、实则恒空或恒错**，而且因为"不报错"长期不可见。

## 现象

同一天实测 `-h` / 真实输出后连发现四处：

| 工具 | 原接线 | 真实语义 | 后果 |
|---|---|---|---|
| nmap `-oG -` | 取 `split("/")[0]` 当端口号、**不看 state** | grepable 端口项格式 `<port>/<state>/<proto>/<owner>/<service>/<rpc>/<version>`，实测 `80/closed/tcp//http///` | `closed` 端口也进"开放端口"集合 ⇒ 端口误报，后续还对不存在的端口做服务探测 |
| fff | 只喂一个 `https://{domain}`，用 `-S`（保存**所有**响应）且不给 `-o` | fff（tomnomnom，"The Fairly Fast Fetcher"）**不是目录模糊工具**：并发抓 stdin 上的 URL 列表 → 把命中 `--save-status` 的响应落到 `-o` 目录 → `<url> <status>` 打到 stdout；**未给 `-o` 时默认写当前目录** | ① 产出恒为空（只有一个主页，root 通常不算有效端点）；② 响应文件写进**工作目录**污染项目根 |
| unfurl | `args=["hosts"]` | unfurl 的 MODE 列表只有 `keys / values / keypairs / domains / ...`，**没有 `hosts`**；取 hostname 的正确模式是 `domains`（"The hostname (e.g. sub.example.com)"） | unfurl 报错或无输出 ⇒ host 分布统计恒为空 |
| anew | `args=["-q"]` | `-q` = "quiet mode (**no output at all**)"；正确旗标是 `-d`："don't append anything to the file, just print the new lines to stdout" | stdout 恒空 ⇒ 解析永远得到空集，函数静默返回原集合（**等于没接**）。该 bug 此前不可见：anew 二进制一直没装，代码路径走不到 |

## 根因

接线时把"工具名字像什么"当成"工具做什么"，没有跑 `-h`、也没有用真实输出验证解析。叠加两个放大器：

1. **二进制缺失时 `_check_tool` 只返回 False 并静默跳过** ⇒ 错误的接线**没有任何报错面**；
2. 解析写成了"取不到就返回空集"，空集又被当成"目标没有"，而不是"解析错了"。

## 反例 / 不这么做会怎样

- 只修"端口解析"不修旗标 ⇒ 统计/去重类工具继续静默空转，报告里"0 条"会被解读成"目标干净"。
- 反过来只改旗标、不看 `-o` 落点 ⇒ fff 这类工具会把响应体写进工作目录（污染仓库）。

## 修法

- nmap：拆出 `state = parts[1]`，**只收 `state == "open"`**；极简格式（仅端口号）无法判断状态 ⇒ 保守不采信。
- fff：内置路径字典拼候选 URL → 只保存"存在"类状态码 → `-o` 固定到 `TMP_DIR`（**绝不写工作目录**）→ 从 stdout 解析 → 收尾清掉落盘响应体。
- unfurl：`args=["domains"]`。
- anew：`args=["-d"]`。

## 为什么这样修

- 四处全部**只对参数/解析做定点修正**，不动调度、不动并发、不动产物结构 —— 零行为扩散。
- 保留"取不到就返回空"的 fail-open 形态（避免为了暴露问题而让主流程崩），但把"为什么取不到"写进注释/日志，靠 `tests/test_tool_wiring_regressions.py` 的"声明 ↔ 接线"守卫防止回退。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/recon.py`（nmap parse）：

```python
                            if "/" in p:
                                # ⚠️ 2026-09-17 修正（实测 `nmap -oG -` 输出）：
                                #   grepable 行的端口项格式为
                                #     <port>/<state>/<proto>/<owner>/<service>/<rpc>/<version>
                                #   实测样例：`80/closed/tcp//http///`
                                #   原代码只取 split("/")[0] 拿端口号、**不看 state**，
                                #   于是把 `closed` 端口也加进"开放端口"集合 → 端口误报
                                #   （后续还会对这些并不存在的端口做服务探测）。
                                #   只收 state == open 的端口。
                                parts = p.split("/")
                                port_str = parts[0].strip()
                                state = parts[1].strip().lower() if len(parts) > 1 else ""
                                if port_str.isdigit() and state == "open":
                                    ports.add(int(port_str))
```

`src/vulnclaw/modules/recon.py`（`_file_ffuzz` docstring）：

```python
        ⚠️ 2026-09-17 修正（原接线与工具真实语义不符，已实测确认）：
          fff（tomnomnom/fff，"The Fairly Fast Fetcher"）**不是目录模糊工具**。
          它的真实能力是：并发抓取 stdin 上的 URL 列表 → 把命中 `--save-status` 的响应
          落到 `-o` 目录 → 并把 `<url> <status>` 打到 stdout
          （**未给 `-o` 时默认写当前目录**）。
          原实现只喂一个 `https://{domain}`，且用 `-S`(--save 保存**所有**响应) 又不给 `-o`，
          后果两条：① 产出恒为空（只有一个主页，root 通常还不算有效端点）；
          ② 响应文件写进**工作目录**，污染项目根。
          现改为正确用法：内置路径字典拼候选 URL → 只保存"存在"类状态码 → `-o` 固定到
          TMP_DIR（绝不写工作目录）→ 从 stdout 解析 URL；收尾清掉落盘响应体。
```

`src/vulnclaw/modules/recon.py`（unfurl）：

```python
                # ⚠️ 2026-09-17 修正（实测 `unfurl -h`）：
                #   原用 "hosts"，但 unfurl 的 MODE 列表只有 keys / values / keypairs /
                #   domains / ...，**没有 hosts**。取 hostname 的正确模式是 `domains`
                #   （"The hostname (e.g. sub.example.com)"）。用错模式导致 unfurl
                #   报错或无输出 → 下面的 host 统计恒为空。
                args=["domains"],
```

`src/vulnclaw/modules/recon.py`（anew）：

```python
                # ⚠️ 2026-09-17 修正（实测 `anew -h`）：
                #   原用 `-q`，但 -q = "quiet mode (no output at all)" → stdout 恒为空，
                #   下面的解析永远得到空集，函数静默返回原集合（等于没接）。
                #   正确旗标是 `-d`："don't append anything to the file, just print the
                #   new lines to stdout" —— 正是"只输出去重后的新行"的语义。
                #   （该 bug 此前不可见：anew 二进制一直没装，代码路径走不到。）
                args=["-d"],
```
