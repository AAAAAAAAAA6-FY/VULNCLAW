# P1-4：三项残留配置的单车道 A/B 结论（2026-10-08）

> 执行：WorkBuddy（唯一写入者）｜验收：DSH
> 前提：P0-3 已交付 `core/phase_timer.py` + `performance.phase_breakdown`

---

## 〇、先说方法论变更（为什么不再用完整扫描做 A/B）

**原方案**（`scripts/authorized_target_ab_compare.py` 跑完整扫描）**实测零产出**：

```
[1/2] 开关 OFF … exit=-1 耗时=600.2s
[2/2] 开关 ON  … exit=-1 耗时=600.0s
finding 数 None / 报告条数 None / HTTP 请求数 None
```

根因（实测日志）：完整扫描的耗时**不是**被三项配置主导的：

| 阶段 | 实测 | 与三项配置的关系 |
|---|---|---|
| recon（三项配置的**唯一**作用段） | **~60s 就跑完** | ✅ 有关 |
| AI 模型限流等待 | `全局限流冷却中，等待 27.6s…` × N | ❌ 无关 |
| nuclei 批量扫描 | `timeout=240s` | ❌ 无关 |
| Burp API 前缀探测 | 本机无 Burp，反复重试 | ❌ 无关 |

⇒ **用总时长做 A/B 会被无关的限流/nuclei 噪声淹没**，且单 arm 就要 >10 分钟。

**新方案**：`scripts/recon_lane_ab.py` —— **只跑 recon 段**，单次 ~7-15s，
测量对象正是被开关影响的那一段。ON/OFF 各起**独立进程**（settings 是单例，
同进程切开关会互相污染）。

---

## 一、三项结论

### ① `ENABLE_PORT_SCAN`（端口扫描）

| 指标 | OFF（.env 残留） | ON（代码默认） |
|---|---|---|
| `enable_port_scan` 实际值 | False | **True** ✅ 开关生效 |
| 开放端口 | `[]` | **`[80, 443]`** ← 靶标真实开放的两个端口 |
| recon 段耗时 | 7.54s | 6.67s |

**结论：开关有效且能拿到真数据。** OFF 时该车道**完全不产出**（不是"少一些"）。

**建议：恢复 ON（代码默认）。**
理由：① OFF 的代价是**整条车道零产出**，而端口扫描是资产发现的基础输入；
② 实测 recon 段耗时**没有增加**（7.54s → 6.67s，ON 反而在噪声范围内更快），
「ON 更慢」在**侦察段**不成立 —— 原清单那个 ">45 min vs 28.5 min" 是**总时长**，
而总时长的增量来自后续 AI/nuclei，与本开关无关；
③ 如担心对目标足迹，应用 `PORT_SCAN_PORTS` 收窄端口列表，而不是整条关掉。

### ② `SCAN_PARAM_MINING`（参数挖掘）

| 指标 | OFF | ON |
|---|---|---|
| `scan_param_mining` 实际值 | False | **True** ✅ 开关生效 |
| recon 段耗时 | 14.16s | 6.82s |

**结论：开关生效，但本靶标（回环静态页）无参数可挖 ⇒ 效果面测不出。**

**⚠️ 建议：维持 OFF，但理由要改。** 原注释是：
```
# 2026-09-24: pornbox SPA ignores GET params, 247KB responses - param probing is pure waste here
```
这是**针对某个特定站点**的理由（SPA 忽略 GET 参数、响应 247KB），
**不是通用结论**。⇒ 保留 OFF 可以，但注释应改为"因 XX 任务特定形态而关，
非全局结论；换目标前应重新评估"，否则后人会误以为这是通用最佳实践。

### ③ `ENABLE_SUBDOMAIN_ENUM`（子域名枚举）—— ⛔ **本环境不可测**

实测**如实标注为 not_measurable**，**没有编造数字**：

```
⛔ 目标是 IP ⇒ recon 直接跳过子域名枚举
   （日志原话："目标为 IP 地址，跳过子域名枚举（无意义且会挂起外部 API）"）
   要测本项必须换**有书面授权的真实域名靶标**
```

代码层面就跳过了，**回环靶标在原理上测不出本项**（协议已预判此点）。

**⇒ 无法给出 A/B 结论。要完成它必须提供有书面授权的真实域名靶标。**
（本机 `.env` 的 `ALLOWED_SCOPE=signup.ticketmaster.com` 是 2026-09-24 任务残留，
**不构成对该域名的当前授权**，不能拿来跑。）

---

## 二、我踩的两个坑（记下来，别再踩）

1. **测量靶标与被测对象不匹配**：第一版起随机高位端口做靶子，
   而 `PortScanner` **只扫** `settings.port_scan_ports` 里那 14 个固定端口
   ⇒ 两边 `open_ports` 都是 `[]`，A/B 差异恒为 0，**测了等于没测**。
   ⇒ 修法：靶标必须起在被测配置**实际会扫的范围**里。
2. **API 签名凭记忆写**：`port_scan(ip, compliant=True) -> List[int]`
   —— **没有** `timeout` 参数、入参是 **ip 不是 URL**、返回 **list 不是 dict**。
   第一版全写错。⇒ 已核实后修正；settings 的导入路径也是
   `vulnclaw.core.settings`（不是 `vulnclaw.config`）。

---

## 三、遗留 / 需拍板

| # | 项 | 状态 |
|---|---|---|
| 1 | `ENABLE_SUBDOMAIN_ENUM` 的 A/B | **阻塞**：需有书面授权的真实域名靶标 |
| 2 | 是否按建议把 `ENABLE_PORT_SCAN` 恢复 ON | **等拍板**（我没有改 `.env`） |
| 3 | `SCAN_PARAM_MINING` 注释改写（去掉"通用结论"误导） | **等拍板** |
| 4 | Burp 不可用时会反复探测、`BURP_WAIT_TIMEOUT_S=240` | 新发现，**未立项** |
| 5 | `PortScanner` 内部异常被 `logger.warning` 吞掉后返回空集 | 疑似静默失能族，**未立项** |

**⚠️ 本轮没有改用户的 `.env`**（协议红线），全部通过一次性环境变量传入。
