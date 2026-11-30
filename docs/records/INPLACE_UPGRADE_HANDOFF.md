# Windows 11 25H2 zh-CN 就地升级交接文档（INPLACE_UPGRADE_HANDOFF）

> 生成：os-iso-prepare（subagent of lead）· 2026-11-25 · 本文档面向**升级重启后的新会话**

## 1. 背景与目标

- 本机：Windows 11 25H2 家庭中文版，build **26200.8457**（EditionID=CoreCountrySpecific）
- 病灶：CBS 组件存储损坏（VM/WSL 家族 CSI payload+metadata），Windows Update 无修复载荷（0x800f0915）
- 处方：**就地升级修复（in-place upgrade repair）**——用户已批准，含升级触发的自动重启
- 触发机制：lead 在其余战线收工后于 `_runtime_cache/GO_INPLACE_UPGRADE` 落一个空文件（或任意内容）即点火

## 2. ISO 获取记录（三通道判决 + 证据）

| 通道 | 结果 | 证据 |
| --- | --- | --- |
| a) Fido（pbatard/Fido master，经 gh-proxy/jsdelivr 兜底） | 拿到直链但**仅有 26H2 (26300.9457)**，无 25H2 26200.x；MS 消费页已下架 25H2 ISO；后续活体请求被 MS Sentinel 拒（exit 3） | `_runtime_cache/uup_pkg/fido_out.txt`（URL 含 26300_9457）、`fido_26h2_zhcn.txt`（Sentinel 拒绝） |
| b) uupdump.net（**选中**） | `Windows 11, version 25H2 (26200.10075)` uuid=bb653e4f-2f06-4aa6-9994-d5c692e24009，zh-cn + edition=CORECOUNTRYSPECIFIC；UUP 95 文件 + StoreApps 2798 文件全部落盘（aria2 校验和通过，expected-vs-actual 差集=0） | `_runtime_cache/uup_pkg/files/aria2_script_uup.txt`（33KB）、`aria2_script_apps.txt`（947KB）、`UUPs/`（约 4.5GB） |
| c) MS software-download 页 API | 与通道 a 同源（Fido 即对该页 API 的封装），25H2 已不在架上 | 同 a |

- 事故与修复：隔夜令牌过期导致首轮下载 403 全灭（uup 190 次 / apps 5596 次 errorCode=22）；重拉清单换新令牌后续传，**新旧 403 计数以日志时间戳区分**，12:05 后为零
- 事故与修复 2：Expand-Archive 传播 Mark-of-the-Web → vendor `get_aria2.ps1` 被 AuthorizationManager 拦（提权上下文反复 303 字节失败）；处置：全量 Unblock-File + **弃用 vendor 编排器**，改为自研两段式（非提权下载 + 提权转换）

## 3. 制品清单

| 制品 | 路径 | 状态 |
| --- | --- | --- |
| UUP 转换工作目录 | `_runtime_cache/uup_pkg/` | convert-UUP.cmd 就绪（uup-converter-wimlib v128m，7zr 校验过） |
| ISO 文件 | `_runtime_cache/uup_pkg/<ISO_NAME>` | **待填：ISO_SIZE_BYTES** / SHA256=**待填** / wim build=**待填**（目标 ≥ 26200.8457） |
| 挂载盘符 | `_runtime_cache/iso_drive.txt` | **待填**（由 go_upgrade.ps1 兜底重挂） |
| 点火脚本 | `C:\Users\39624\go_upgrade.ps1` | 已落盘：setup.exe /auto upgrade /quiet /dynamicupdate disable /noreboot 首段 + 电源检查 + 3010/1641→20s 后重启 |
| GO 看门狗 | `_runtime_cache/go_watch.ps1` | 20s 轮询 GO；点火无证据时每 15 分钟重燃（防 UAC 无人点击静默取消） |
| ISO 信息 | `_runtime_cache/iso_info.txt` | ISO_PATH=...（go_upgrade.ps1 读取） |

## 4. 点火与执行语义（GO 之后发生什么）

1. `go_watch.ps1` 检测 GO → 改名 `GO_INPLACE_UPGRADE.consumed` → 后台拉起 `go_upgrade.ps1`
2. `go_upgrade.ps1`：非管理员→UAC 自提权（**需要用户点击一次 UAC**）→ 电源检查（电池机必须接 AC）→ 读 iso_info.txt →（必要时）重挂 ISO → 记录盘符到 iso_drive.txt
3. 执行 `setup.exe /auto upgrade /quiet /dynamicupdate disable /noreboot`（首段，约 10-40 分钟，日志 `_runtime_cache/go_upgrade.log`）
4. exit 3010/1641 → `shutdown /r /t 20`（**用户批准的重启**；升级 offline 阶段 30-90 分钟，多次自动重启）
5. exit 非 3010/1641 → **不重启**，查 `C:\$WINDOWS.~BT\Sources\Panther\setupact.log` / `setuperr.log`

## 5. 升级完成后（新会话）必做清单

1. **组件存储修复验证**（管理员 PowerShell）：
   `dism /Online /Cleanup-Image /RestoreHealth /Source:wim:<ISO_DRIVE>:\sources\install.wim:<IDX> /LimitAccess`
   - `<IDX>` 用家庭中文版映像索引（升级后新会话跑 `dism /Get-WimInfo /WimFile:<ISO_DRIVE>:\sources\install.wim` 按 Name=家庭中文版/CoreCountrySpecific 确认；本任务预检结果见第 3 节待填项）
   - 验证：随后 `dism /Online /Cleanup-Image /ScanHealth` 应无 0x800f0915/0x800f081f；可选 `sfc /scannow`
2. **启用虚拟机平台**：`dism /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart`（如 WSL 内核缺失：`wsl --update`）
3. **重启**
4. **启动 Docker Desktop**
5. **验收**：`docker run hello-world`
6. **vulhub 容器化 CVE 复现弧解锁**：跑 `scripts/fixture_health_check.py` 类自检脚本核对沙箱能力从降级转正常

收尾清理（临时产物用完删）：`go_watch.ps1`、`go_watch.heartbeat`、`go_watch.log`、`GO_INPLACE_UPGRADE.consumed`、`go_upgrade.log`；**ISO 文件保留**（RestoreHealth 的 /Source 还要用）。

## 6. 旁路提醒

- 升级重启会杀掉一切进程：**lab 8090**（升级前 PID 22212 LISTENING）重启后需人工拉起
- `src/` 全程只读未动；`.codebuddy/`、`~/.pua/` 未触碰；无 git 提交
- 本机虚拟化未启用的历史结论在升级+VMP 启用后可能改变，能力自检以脚本实测为准
