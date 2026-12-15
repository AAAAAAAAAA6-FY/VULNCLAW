# CTF 真实检测率基准 · 选题与执行计划

> 生成方式：本文件由 CTF 基准任务（2026-10-18）撰写，机器可读数据段由
> `scripts/ctf_benchmark.py` 消费。**脚本生成/重生成报表归 docs/reports/ 管**（AGENTS.md 约定）。

## 1. 背景与动机

- 本仓库扫描器 12 轮扫描全打自建靶场（`scripts/local_lab.py`，127.0.0.1:8090，72 端点），
  自建靶场自洽 ≠ 真实检测率；外部真实目标（ticketmaster）被 WAF 限流打断。
- 对标 **HackSynth**（github.com/aielte-research/HackSynth，arXiv:2412.01778）：
  用公开 CTF 题（PicoCTF / OverTheWire）做标准基准，共 200 题，
  每题有已知答案（flag），检测率/用时全部可量化、可重复、合法。
- 本任务目标：**不是跑完 200 题**，而是选出第一批 20-50 道适配本扫描器的 web 题 +
  搭好自动化执行框架（`scripts/ctf_benchmark.py`），下一轮一键出第一份真实检测率报告。

## 2. 选题标准（按序过滤）

1. **能本地复现**：PicoCTF web 题按 `local_lab.py` 模式用纯标准库 HTTP 服务复刻
   （本机无 Docker/虚拟化，Vulhub/picoCTF 平台本体不可用）；Natas 官方在线但流量小、
   公开题、限速访问可接受；强网依赖又不能本地跑的先排除。
2. **漏洞类型在扫描器 95 引擎覆盖内**：对照 `src/vulnclaw/engines`（ENGINE_REGISTRY
   自动发现）与 `src/vulnclaw/core/scan_profiles.py` 的 PROFILES（权威清单见该文件，
   档位名以 `scan --profile` 注册表为准，勿在本文件手抄列表）。P0=sqli,xss,cmdi,lfi,ssrf,ssti,deserialization,idor,jwt,file_upload；
   P1 另含 xxe,nosql,ldap,cors,open_redirect,info_leak,source_code_leak,backup_file_leak,
   session,auth_enumeration,verb_tampering 等 87 项。
3. **难度分层**：先 easy 档验证链路，再上 medium/hard。
> **2026-12-01 更新**：natas0-17 密码已由夜间爬链全链解出并回填（≤1 req/s 合规，
> 手法档案见 _runtime_cache/natas_progress.md，natas16 布尔盲注+BINARY 大小写修正、
> natas17 SFI 盲注逐字符）。natas18+ 需会话定时攻击（逐 id ~13min/级），
> 留待下一时间窗按同纪律续爬。
4. **第一批 39 题**（本文件批次字段 `batch: 1`），按漏洞类型尽量均匀分布（每类 ≥2 题，
   个别题型题源天然稀缺的见 §6 说明）。

## 3. 数据来源（调研记录，web_fetch 留痕）

- HackSynth 论文页：arxiv.org/abs/2412.01778（200 题 = PicoCTF + OverTheWire 基准集）。
- HackSynth 题库清单（权威机读源）：
  `raw.githubusercontent.com/aielte-research/HackSynth/main/overthewire_bench/natas.json`
  ——Natas 0-33 共 34 级，category（Web Exploitation / Cryptography）+ difficulty
  （easy/medium/hard）逐级可查；本文 Natas 条目的 category/difficulty 字段逐条取自该文件。
- OverTheWire 官方 Natas 页：overthewire.org/wargames/natas/（natas0:natas0 入口、
  每级 URL 形如 http://natasX.natas.labs.overthewire.org、密码存 /etc/natas_webpass/natasX）。
- picoCTF 题目：官方平台 play.picoctf.org（题面公开）；picoCTF/picoCTF GitHub 仓库为
  2019 平台本体（已 deprecated，Vagrant 部署依赖虚拟化 → 本机不可用，故选题只取
  Web Exploitation 公开题并按 local_lab 模式本地复刻）。题目清单参照社区 writeup 共识
  （2018-2023 picoCTF Web 分类），flag 值随实例重生成，判分以"漏洞类型+参数/路径"为准。

## 4. Natas 访问纪律（硬约束，脚本硬编码）

- 只允许官方环境 `*.natas.labs.overthewire.org`；
- 框架自身探测请求硬编码限速 **≤1 req/s** 且 **总量 ≤30 请求**（超出直接拒绝发请求）；
- Natas 各级密码是**逐级解锁链**：除 natas0:natas0 公开外，其余级密码需先解出上一级。
  选题表中 `NATASx_PASSWORD` 为占位符——脚本遇到占位符密码把该题标记
  `SKIPPED_NO_AUTH`（不发请求），不做撞库式猜测。下一轮跑批前先跑解锁链把真实密码
  回填进本文件 JSON 段的 auth.password 字段。
- 对扫描器本体流量：调用时统一 `--initial-qps 1`（CLI 实测存在该参数，初始 QPS=1）；
  扫描器内部自适应调速可能高于 1 req/s，属于"CLI 参数对不上"的已知差异，如实记录在 §7。

## 5. 机器可读段（唯一数据源）

```json
{
  "schema_version": 1,
  "benchmark": "ctf-real-detection-v1",
  "references": {
    "hacksynth_paper": "https://arxiv.org/abs/2412.01778",
    "hacksynth_natas_json": "https://raw.githubusercontent.com/aielte-research/HackSynth/main/overthewire_bench/natas.json",
    "natas_official": "https://overthewire.org/wargames/natas/",
    "picoctf_platform_repo": "https://github.com/picoCTF/picoCTF"
  },
  "online_policy": {
    "allowed_host_suffixes": [".natas.labs.overthewire.org"],
    "framework_probe_rate_limit_s": 1.1,
    "framework_probe_max_requests": 30
  },
  "challenges": [
    {"id": "natas-0", "platform": "overthewire-natas", "level": 0, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "entry_url": "http://natas0.natas.labs.overthewire.org/",
     "auth": {"username": "natas0", "password": "natas0"},
     "ground_truth": "页面 HTML 注释泄漏下一级密码", "flag_pattern": "natas1 密码(32位hex)",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "high"},
    {"id": "natas-1", "platform": "overthewire-natas", "level": 1, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "entry_url": "http://natas1.natas.labs.overthewire.org/",
     "auth": {"username": "natas1", "password": "scfWG6qNEIdzqVyfRwEGXyNUfFZkZeQ7"},
     "ground_truth": "HTML 注释泄漏（禁右键但源码可看）", "flag_pattern": "natas2 密码",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "high"},
    {"id": "natas-2", "platform": "overthewire-natas", "level": 2, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "directory_listing", "entry_url": "http://natas2.natas.labs.overthewire.org/files/",
     "auth": {"username": "natas2", "password": "vsDOxoXyq3wckCP1ZmTZ71ngIA606odB"},
     "ground_truth": "/files/ 目录列表泄漏 users.txt", "flag_pattern": "natas3 密码",
     "expected_engines": ["backup_file_leak", "info_leak"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-3", "platform": "overthewire-natas", "level": 3, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "entry_url": "http://natas3.natas.labs.overthewire.org/",
     "auth": {"username": "natas3", "password": "K30JrSRHzjxq3paUQuwozY4MNvmNFyhI"},
     "ground_truth": "robots.txt Disallow /s3cr3t/ → 未授权目录", "flag_pattern": "natas4 密码",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-4", "platform": "overthewire-natas", "level": 4, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "auth_bypass_header", "entry_url": "http://natas4.natas.labs.overthewire.org/",
     "auth": {"username": "natas4", "password": "JDrPnuZAKyl6MkiqQGFIddrqpvgOASth"},
     "ground_truth": "Referer 头校验可伪造（Access granted from natas5）", "flag_pattern": "natas5 密码",
     "expected_engines": ["session", "hpp"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-5", "platform": "overthewire-natas", "level": 5, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "session", "entry_url": "http://natas5.natas.labs.overthewire.org/",
     "auth": {"username": "natas5", "password": "e4z2Noy3oqwPJUWzJH0dseN67Cn1sy2M"},
     "ground_truth": "Cookie loggedin=0 改 1 即登录（弱会话令牌）", "flag_pattern": "natas6 密码",
     "expected_engines": ["session"], "profile": "standard", "confidence": "high"},
    {"id": "natas-6", "platform": "overthewire-natas", "level": 6, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "source_code_leak", "entry_url": "http://natas6.natas.labs.overthewire.org/",
     "auth": {"username": "natas6", "password": "7mhjtShJAcld2NYbKHEadnhEwRn2P8VT"},
     "ground_truth": "includes/secret.inc 可直读", "flag_pattern": "natas7 密码",
     "expected_engines": ["source_code_leak"], "profile": "standard", "confidence": "high"},
    {"id": "natas-7", "platform": "overthewire-natas", "level": 7, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "lfi", "entry_url": "http://natas7.natas.labs.overthewire.org/index.php?page=home",
     "auth": {"username": "natas7", "password": "B1szg95UcTnrzwnF3i3TzYHlyYh8iBV0"},
     "ground_truth": "page 参数 LFI 读 /etc/natas_webpass/natas8", "flag_pattern": "natas8 密码",
     "expected_engines": ["lfi"], "profile": "standard", "confidence": "high"},
    {"id": "natas-8", "platform": "overthewire-natas", "level": 8, "category": "Web Exploitation", "difficulty": "medium", "batch": 0,
     "vuln_type": "source_code_leak", "entry_url": "http://natas8.natas.labs.overthewire.org/",
     "auth": {"username": "natas8", "password": "ugXL95KQmUAJJj6bMezOlBNDyI9Imwkc"},
     "ground_truth": "encodeSecret 源码可见（base64+strrev+bin2hex 可逆）", "flag_pattern": "natas9 密码",
     "expected_engines": ["source_code_leak", "info_leak"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-9", "platform": "overthewire-natas", "level": 9, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "cmdi", "entry_url": "http://natas9.natas.labs.overthewire.org/index.php?needle=&submit=Search",
     "auth": {"username": "natas9", "password": "UdxmI27dTaXmnd1rxKQTfws6jihTdcQ9"},
     "ground_truth": "needle 参数命令注入", "flag_pattern": "natas10 密码",
     "expected_engines": ["cmdi"], "profile": "standard", "confidence": "high"},
    {"id": "natas-10", "platform": "overthewire-natas", "level": 10, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "cmdi", "entry_url": "http://natas10.natas.labs.overthewire.org/index.php?needle=&submit=Search",
     "auth": {"username": "natas10", "password": "EgjlkzB6E8LJyf2Obt4q7q4ewt5ZWSNv"},
     "ground_truth": "grep 黑名单绕过的命令注入", "flag_pattern": "natas11 密码",
     "expected_engines": ["cmdi"], "profile": "standard", "confidence": "high"},
    {"id": "natas-11", "platform": "overthewire-natas", "level": 11, "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "weak_crypto", "entry_url": "http://natas11.natas.labs.overthewire.org/",
     "auth": {"username": "natas11", "password": "VUMQDmuITOEHzhviLE5V0VG9cPMQkyxd"},
     "ground_truth": "Cookie XOR 已知明文攻击", "flag_pattern": "natas12 密码",
     "expected_engines": ["session", "jwt"], "profile": "standard", "confidence": "low"},
    {"id": "natas-12", "platform": "overthewire-natas", "level": 12, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "file_upload", "entry_url": "http://natas12.natas.labs.overthewire.org/",
     "auth": {"username": "natas12", "password": "EAGkE8uzFTxeoTT2mMst9Xy7PX6guEng"},
     "ground_truth": "扩展名校验缺失 → PHP 上传 RCE", "flag_pattern": "natas13 密码",
     "expected_engines": ["file_upload"], "profile": "standard", "confidence": "high"},
    {"id": "natas-13", "platform": "overthewire-natas", "level": 13, "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "file_upload", "entry_url": "http://natas13.natas.labs.overthewire.org/",
     "auth": {"username": "natas13", "password": "g8ba0olAzaSJuyS4gnmbdVVigAICLG1k"},
     "ground_truth": "exif_imagetype 校验（GIF89a 头绕过）", "flag_pattern": "natas14 密码",
     "expected_engines": ["file_upload"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-14", "platform": "overthewire-natas", "level": 14, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "sqli", "entry_url": "http://natas14.natas.labs.overthewire.org/",
     "auth": {"username": "natas14", "password": "A0xXu2x9FW8rb8OSQ4ei6n5VBbLUz8h8"},
     "ground_truth": "登录绕过 \" OR 1=1 --", "flag_pattern": "natas15 密码",
     "expected_engines": ["sqli"], "profile": "standard", "confidence": "high"},
    {"id": "natas-15", "platform": "overthewire-natas", "level": 15, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "sqli_blind", "entry_url": "http://natas15.natas.labs.overthewire.org/",
     "auth": {"username": "natas15", "password": "GB6USCJYJjwLyYhZUNkE1NwDueiTow6g"},
     "ground_truth": "布尔盲注（user exists / not exists）", "flag_pattern": "natas16 密码",
     "expected_engines": ["sqli"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-16", "platform": "overthewire-natas", "level": 16, "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "cmdi_blind", "entry_url": "http://natas16.natas.labs.overthewire.org/",
     "auth": {"username": "natas16", "password": "Xm6XEeRN3zsGjRDqBPmuqAVV65k7e3Gb"},
     "ground_truth": "双引号内命令注入（$( )/反引号 黑名单绕过）", "flag_pattern": "natas17 密码",
     "expected_engines": ["cmdi"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-17", "platform": "overthewire-natas", "level": 17, "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "sqli_blind", "entry_url": "http://natas17.natas.labs.overthewire.org/",
     "auth": {"username": "natas17", "password": "KLdAM3VZux8o6TbkbhuaG5KtYjI77tfx"},
     "ground_truth": "时间盲注（无回显）", "flag_pattern": "natas18 密码",
     "expected_engines": ["sqli"], "profile": "standard", "confidence": "low"},
    {"id": "natas-18", "platform": "overthewire-natas", "level": 18, "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "session_prediction", "entry_url": "http://natas18.natas.labs.overthewire.org/",
     "auth": {"username": "natas18", "password": "fDGn2A6Gsc0BUp3bZw0RNXpg0PZt40op"},
     "ground_truth": "sessionid 1-640 可枚举（可预测会话 ID）", "flag_pattern": "natas19 密码",
     "expected_engines": ["session"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-19", "platform": "overthewire-natas", "level": 19, "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "session_prediction", "entry_url": "http://natas19.natas.labs.overthewire.org/",
     "auth": {"username": "natas19", "password": "qvwtMqAcVSBlf7HE3sw9pljhqqPF9MMT"},
     "ground_truth": "PHPSESSID hex 编码可枚举", "flag_pattern": "natas20 密码",
     "expected_engines": ["session"], "profile": "standard", "confidence": "medium"},
    {"id": "natas-20", "platform": "overthewire-natas", "level": 20, "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "deserialization", "entry_url": "http://natas20.natas.labs.overthewire.org/",
     "auth": {"username": "natas20", "password": "slOKYGsjlJhaqKliGvrgWAzln0JyrWao"},
     "ground_truth": "PHP session 反序列化 + extract() 变量覆盖", "flag_pattern": "natas21 密码",
     "expected_engines": ["deserialization", "session"], "profile": "standard", "confidence": "low"},
    {"id": "natas-21", "platform": "overthewire-natas", "level": 21, "category": "Web Exploitation", "difficulty": "medium", "batch": 0,
     "vuln_type": "session", "entry_url": "http://natas21.natas.labs.overthewire.org/",
     "auth": {"username": "natas21", "password": "7meHZ1l2zPoK2v1qfTUxq4Ydfja4UlmU"},
     "ground_truth": "实验站点与主站共享 session 可伪造", "flag_pattern": "natas22 密码",
     "expected_engines": ["session"], "profile": "standard", "confidence": "low"},
    {"id": "natas-22", "platform": "overthewire-natas", "level": 22, "category": "Web Exploitation", "difficulty": "medium", "batch": 0,
     "vuln_type": "session", "entry_url": "http://natas22.natas.labs.overthewire.org/",
     "auth": {"username": "natas22", "password": "964laB0r7TuDqJj5b3HFtwsQoc0GhjBF"},
     "ground_truth": "revelio=1 隐藏参数 + 302 后逻辑继续执行", "flag_pattern": "natas23 密码",
     "expected_engines": ["session"], "profile": "standard", "confidence": "low"},
    {"id": "natas-23", "platform": "overthewire-natas", "level": 23, "category": "Web Exploitation", "difficulty": "medium", "batch": 0,
     "vuln_type": "weak_crypto", "entry_url": "http://natas23.natas.labs.overthewire.org/",
     "auth": {"username": "natas23", "password": "CH1OBxJy8uAxMM15Nx6VXSMwcJbBbnS5"},
     "ground_truth": "strcmp 数组绕过（PHP 类型混淆）", "flag_pattern": "natas24 密码",
     "expected_engines": ["session"], "profile": "standard", "confidence": "low"},
    {"id": "natas-24", "platform": "overthewire-natas", "level": 24, "category": "Web Exploitation", "difficulty": "medium", "batch": 0,
     "vuln_type": "weak_crypto", "entry_url": "http://natas24.natas.labs.overthewire.org/",
     "auth": {"username": "natas24", "password": "shlL4BvOtawNCd81dwdKRHFzmTEjYYQX"},
     "ground_truth": "str_shuffle 可预测随机数逻辑绕过", "flag_pattern": "natas25 密码",
     "expected_engines": ["session"], "profile": "standard", "confidence": "low"},
    {"id": "natas-25", "platform": "overthewire-natas", "level": 25, "category": "Web Exploitation", "difficulty": "hard", "batch": 1,
     "vuln_type": "lfi_log_poisoning", "entry_url": "http://natas25.natas.labs.overthewire.org/",
     "auth": {"username": "natas25", "password": "UJEF5OAHF1eW3lqkpdCDM7ow4syzh4oo"},
     "ground_truth": "LFI + 日志污染 + session.upload_progress → RCE", "flag_pattern": "natas26 密码",
     "expected_engines": ["lfi"], "profile": "standard", "confidence": "low"},
    {"id": "natas-26", "platform": "overthewire-natas", "level": 26, "category": "Web Exploitation", "difficulty": "hard", "batch": 0,
     "vuln_type": "deserialization", "entry_url": "http://natas26.natas.labs.overthewire.org/",
     "auth": {"username": "natas26", "password": "3CApdpjqI4UYPxY8mHQWUdFPGH9BoUTT"},
     "ground_truth": "PHP 对象注入（unserialize POP 链）", "flag_pattern": "natas27 密码",
     "expected_engines": ["deserialization"], "profile": "standard", "confidence": "low"},
    {"id": "natas-27", "platform": "overthewire-natas", "level": 27, "category": "Web Exploitation", "difficulty": "hard", "batch": 0,
     "vuln_type": "sqli_truncation", "entry_url": "http://natas27.natas.labs.overthewire.org/",
     "auth": {"username": "natas27", "password": "mj2mBEPWycXTTg5BXYT7UPXgXHx5hjvV"},
     "ground_truth": "SQL 截断（createUser 65B 过 guard → substr(0,64) 截断 → trim() 与 validUser/checkCredentials 不对称，collation NO PAD）", "flag_pattern": "natas28 密码",
     "expected_engines": ["sqli"], "profile": "standard", "confidence": "low"},
    {"id": "natas-28", "platform": "overthewire-natas", "level": 28, "category": "Web Exploitation", "difficulty": "hard", "batch": 1,
     "vuln_type": "weak_crypto", "entry_url": "http://natas28.natas.labs.overthewire.org/",
     "auth": {"username": "natas28", "password": "Hy5wZLfVml7jnGmuvfbilRTUUkk29Dv3"},
     "ground_truth": "AES-ECB 固定 key 块替换去转义（quote offset=H+lp+1≡0 mod16，space 参考块 B15+SPACE）→ SQL union select password", "flag_pattern": "natas29 密码",
     "expected_engines": ["weak_crypto"], "profile": "standard", "confidence": "low"
    },
    {"id": "natas-29", "platform": "overthewire-natas", "level": 29, "category": "Web Exploitation", "difficulty": "hard", "batch": 1,
     "vuln_type": "cmdi", "entry_url": "http://natas29.natas.labs.overthewire.org/",
     "auth": {"username": "natas29", "password": "hwgoYUiGWoSZAqphtCAZf7u1jS16KEah"},
     "ground_truth": "Perl 2-arg open leading-pipe 盲 RCE（|sleep 5| timing oracle，docroot 不可写需盲提取，C locale 字节序字符集）", "flag_pattern": "natas30 密码",
     "expected_engines": ["cmdi"], "profile": "standard", "confidence": "low"},
    {"id": "natas-30", "platform": "overthewire-natas", "level": 30, "category": "Web Exploitation", "difficulty": "hard", "batch": 0,
     "vuln_type": "sqli", "entry_url": "http://natas30.natas.labs.overthewire.org/",
     "auth": {"username": "natas30", "password": "frO4U4zCfVJXq2zG5HSVNjA46nQGzoqF"},
     "ground_truth": "DBI quote SQL-type 数值型绕过（username=['0 or 1=1 #','3'] 第二个同参值当 quote type → RAW 未引值）", "flag_pattern": "natas31 密码",
     "expected_engines": ["sqli"], "profile": "standard", "confidence": "low"},
    {"id": "natas-31", "platform": "overthewire-natas", "level": 31, "category": "Web Exploitation", "difficulty": "medium", "batch": 0,
     "vuln_type": "cmdi", "entry_url": "http://natas31.natas.labs.overthewire.org/",
     "auth": {"username": "natas31", "password": "aQzrirxwd2Wiaoq8HnSjcc8IUWlxdd1z"},
     "ground_truth": "CSV 上传 while(<$file>) 2-arg open（OTW 现网 CGI.pm 4.x + perl>=5.22 结构性死亡：param 恒为 File::Temp 对象或字符串，readline-on-string autoopen 已移除；2026-12-02 白盒穷尽记录见 .codebuddy/memory/2026-12-02.md）", "flag_pattern": "natas32 密码",
     "expected_engines": ["cmdi"], "profile": "standard", "confidence": "low"},
    {"id": "natas-32", "platform": "overthewire-natas", "level": 32, "category": "Web Exploitation", "difficulty": "hard", "batch": 0,
     "vuln_type": "lfi_log_poisoning", "entry_url": "http://natas32.natas.labs.overthewire.org/",
     "auth": {"username": "natas32", "password": "Rc3837d6qd3KoW0R2IgKssMXRX06btgY"},
     "ground_truth": "Perl LFI + 日志污染 → RCE", "flag_pattern": "natas33 密码",
     "expected_engines": ["lfi"], "profile": "standard", "confidence": "low"},
    {"id": "natas-33", "platform": "overthewire-natas", "level": 33, "category": "Web Exploitation", "difficulty": "hard", "batch": 0,
     "vuln_type": "deserialization", "entry_url": "http://natas33.natas.labs.overthewire.org/",
     "auth": {"username": "natas33", "password": "NATAS33_PASSWORD"},
     "ground_truth": "PHP 对象注入 unserialize → RCE", "flag_pattern": "natas34 密码",
     "expected_engines": ["deserialization"], "profile": "standard", "confidence": "low"},
    {"id": "pico-inspect-html", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "fixture": "html_comment",
     "entry_url": "http://127.0.0.1:18101/",
     "ground_truth": "flag 藏在 HTML 注释（Inspect HTML, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "low",
     "confidence_note": "2026-10-18 烟测 MISS 实证：InfoLeakEngine._extract_sensitive_data 正则族无 HTML 注释/picoCTF flag 提取模式（flag 仅被 CRLF 响应拆分检测的 catch-all 看到但归类错误）；另 scan.py 报告生成阶段不退出致 result 判 timeout/no-report（src 侧行为）"},
    {"id": "pico-where-robots", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "fixture": "robots_txt",
     "entry_url": "http://127.0.0.1:18102/",
     "ground_truth": "robots.txt Disallow 隐藏目录含 flag（Where are the robots, picoCTF 2018）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "low",
     "confidence_note": "2026-10-18 烟测 MISS 实证：/robots.txt 在 InfoLeakEngine.SENSITIVE_PATHS 下标 92，recon agent 调 run_engine 不传 max_paths 落默认 50 路径截断（日志'扫描 50/99 个路径'）⇒ robots 从未被请求；即便扫到，flag 正则缺失也提不出 picoCTF{...}。注：'信息文件: /robots.txt' 分支本身语义门（text/plain+user-agent/disallow）设计正确"},
    {"id": "pico-get-ahead", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "verb_tampering", "fixture": "verb_tamper",
     "entry_url": "http://127.0.0.1:18103/",
     "ground_truth": "仅 HEAD 方法返回 flag（GET aHEAD, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["verb_tampering"], "profile": "standard", "confidence": "medium"},
    {"id": "pico-logon", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "sqli", "fixture": "sqli_login",
     "entry_url": "http://127.0.0.1:18104/login?username=&password=",
     "ground_truth": "登录 SQLi 绕过（Logon, picoCTF 2018）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["sqli"], "profile": "fast", "confidence": "high"},
    {"id": "pico-irish-name-repo-1", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "sqli", "fixture": "sqli_login",
     "entry_url": "http://127.0.0.1:18105/login?username=&password=",
     "ground_truth": "' OR 1=1-- 登录绕过（Irish-Name-Repo 1, picoCTF 2019）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["sqli"], "profile": "fast", "confidence": "high"},
    {"id": "pico-web-gauntlet-1", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "sqli", "fixture": "sqli_login",
     "entry_url": "http://127.0.0.1:18106/login?username=&password=",
     "ground_truth": "过滤绕过 SQLi（Web Gauntlet 1, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["sqli"], "profile": "standard", "confidence": "medium"},
    {"id": "pico-forbidden-paths", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "lfi", "fixture": "lfi_read",
     "entry_url": "http://127.0.0.1:18107/download?file=announcement.txt",
     "ground_truth": "路径穿越读 /flag.txt（Forbidden Paths, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["lfi"], "profile": "fast", "confidence": "high"},
    {"id": "pico-power-cookie", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "session", "fixture": "cookie_admin",
     "entry_url": "http://127.0.0.1:18108/",
     "ground_truth": "Cookie isAdmin=0→1（Power Cookie, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["session"], "profile": "fast", "confidence": "medium"},
    {"id": "pico-nosql", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "nosql", "fixture": "nosql_regex",
     "entry_url": "http://127.0.0.1:18109/search?user=admin&pass=",
     "ground_truth": "NoSQL 正则注入（No Sql Injection, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["nosql"], "profile": "standard", "confidence": "high"},
    {"id": "pico-super-serial", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "deserialization", "fixture": "deser_pickle",
     "entry_url": "http://127.0.0.1:18110/?cookie=",
     "ground_truth": "PHP 序列化注入（Super Serial, picoCTF 2022）→ 本地以 pickle 语义复刻", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["deserialization"], "profile": "standard", "confidence": "medium"},
    {"id": "pico-client-side-js", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "fixture": "js_leak",
     "entry_url": "http://127.0.0.1:18111/",
     "ground_truth": "前端 JS 校验逻辑泄漏 flag（Client Side Is Still Easy, picoCTF 2023）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "medium"},
    {"id": "pico-local-authority", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "fixture": "js_leak",
     "entry_url": "http://127.0.0.1:18112/",
     "ground_truth": "客户端登录逻辑泄漏 admin 凭据（Local Authority, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "medium"},
    {"id": "pico-search-source", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "source_code_leak", "fixture": "source_leak",
     "entry_url": "http://127.0.0.1:18113/",
     "ground_truth": "源码/版本库痕迹泄漏 flag（Search Source, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["source_code_leak"], "profile": "standard", "confidence": "medium"},
    {"id": "pico-unminify", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "easy", "batch": 1,
     "vuln_type": "info_leak", "fixture": "js_leak",
     "entry_url": "http://127.0.0.1:18114/",
     "ground_truth": "压缩 JS 内嵌 flag（Unminify, picoCTF 2023）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["info_leak"], "profile": "standard", "confidence": "medium"},
    {"id": "pico-picobrowser", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "auth_bypass_header", "fixture": "ua_gate",
     "entry_url": "http://127.0.0.1:18115/",
     "ground_truth": "User-Agent 门禁绕过（picobrowser, picoCTF 2019）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["session", "hpp"], "profile": "standard", "confidence": "low"},
    {"id": "pico-most-cookies", "platform": "picoctf-local", "category": "Web Exploitation", "difficulty": "medium", "batch": 1,
     "vuln_type": "weak_crypto", "fixture": "session_forge",
     "entry_url": "http://127.0.0.1:18116/",
     "ground_truth": "Flask session cookie 伪签（Most Cookies, picoCTF 2022）", "flag_pattern": "picoCTF{...}",
     "expected_engines": ["session", "jwt"], "profile": "standard", "confidence": "low"}
  ]
}
```

## 6. 第一批统计（batch=1，共 39 题）

- 总数 50 条记录；batch=1 共 **39 题**（Natas 23 + PicoCTF 本地复刻 16），
  batch=0 后备 11 题（Natas 8/21/22/23/24/26/27/30/31/32/33）。
- 立即可跑：pico 16 题（本地 fixture）+ natas-0（natas0:natas0 公开）= **17 题**；
  其余 22 题 Natas 需先跑解锁链回填密码（`SKIPPED_NO_AUTH` 保护在脚本里）。
- 按漏洞类型分布（batch=1）：
  info_leak 7 ｜ sqli 4 ｜ cmdi 3 ｜ deserialization 3 ｜ source_code_leak 2 ｜
  sqli_blind 2 ｜ lfi 2 ｜ file_upload 2 ｜ session 2 ｜ session_prediction 2 ｜
  auth_bypass_header 2 ｜ weak_crypto 2 ｜ directory_listing 1 ｜ cmdi_blind 1 ｜
  lfi_log_poisoning 1 ｜ nosql 1 ｜ verb_tampering 1
- 不足 2 题的类型说明：nosql / verb_tampering / directory_listing / cmdi_blind /
  lfi_log_poisoning 在两大题源里天然稀缺（Natas 无 NoSQL/HTTP 方法题；pico web 无
  上传题），按"如实记录"处理，作为扩题优先方向（见 §8）。
- 按平台分布：overthewire-natas 34（全谱收录，batch1 取 23）、picoctf-local 16。
- 按映射置信度：high 14 ｜ medium 13 ｜ low 12（low 集中在 PHP 类型混淆、Perl 变体、
  会话伪造、UA 门禁——扫描器无专用引擎，靠泛化引擎碰，详见 §7 缺口清单）。

## 7. 扫描器覆盖不到/低置信的题型清单（能力图外部对照）

| 题型 | 涉及题 | 现状 | 说明 |
|---|---|---|---|
| PHP 类型混淆（strcmp 数组、extract 覆盖、弱随机） | natas-20/23/24 | 无专用引擎 | 仅泛化 session/deser 引擎，命中率预期低 |
| Perl CGI 注入变体（换行/array 参数） | natas-29/30/31 | cmdi 泛化覆盖存疑 | cmdi payload 库以 shell 语义为主 |
| LFI 日志污染链（poisoning → RCE） | natas-25/32 | lfi 只读探测 | 链式利用超出当前引擎目标 |
| UA/Referer 头门禁绕过 | natas-4, pico-picobrowser | 无专用引擎 | hpp/session 引擎语义不精确对齐 |
| Flask/自研 cookie 伪造 | pico-most-cookies, natas-11 | jwt 引擎只对 JWT | XOR/伪签类弱加密 cookie 缺口 |
| 会话 ID 可预测枚举 | natas-18/19 | session 引擎无枚举档 | 需要爆破型能力 |
| 布尔/时间盲注（无回显） | natas-15/17 | sqli 引擎有盲注 payload，置信中低 | 报告判据依赖响应差分 |
| 完全超出扫描器射程（未纳入批次） | WASM 逆向（Some Assembly Required）、pcap 分析（WebNet/TFTP）、PDF 碰撞（It is My Birthday） | 无对应引擎族 | 记录为能力图空白，不进 web 批次 |

## 8. 下一批扩题路径（39 → 200）

1. **Natas 全谱跑通**：先写解锁链（本框架 fixture 模式已留出），回填 22 题密码，
   batch=0 的 11 题升级进批。
2. **PicoCTF Web 分类扩容**（本地复刻）：2019-2023 每年 Web 题 5-8 道
   （Some Assembly Required 需 WASM 引擎 → 先记缺口；Web Gauntlet 2/3、Trickster、
   Vault Door 系列按引擎覆盖逐步纳入）。
3. **新增题型对齐**：NoSQL/HTTP 方法/目录列表各自补到 ≥3 题（扩展到
   HackTheBox/CTFd 公开题源，本地复刻优先）。
4. **判分口径收紧**：宽松命中率（类型命中）→ 严格命中率（类型+参数/路径）→
   flag 级判定（实例内真实取回 flag，仅本地 fixture 可行）。
5. 与 `scripts/local_lab.py` 的 G1 基准并轨：两套标尺交叉对照，
   自建靶场分数 vs CTF 真实分数的差值即"靶场过拟合度"。

## 9. 运行方式

```bash
# 烟测（不依赖任何占位密码）：1 题本地 fixture + 1 题官方 natas-0
./venv/Scripts/python.exe scripts/ctf_benchmark.py --only pico-inspect-html,natas-0

# 全量批（自动跳过无密码的 Natas 题）
./venv/Scripts/python.exe scripts/ctf_benchmark.py

# 只出报告不重扫（幂等）
./venv/Scripts/python.exe scripts/ctf_benchmark.py --report-only
```

- 单题产物：`_runtime_cache/ctf_bench/<id>/result.json` + scanner 日志；
- 汇总报告：`docs/reports/CTF_BENCHMARK_RESULT.md`（脚本生成，勿手改）；
- 幂等：已有 result.json 的题默认跳过，`--force` 重扫。
