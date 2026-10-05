# 2026-09-18 / 20 危险动作在"零隔离"后端上裸跑（Docker 不可用时不再降级 local）

- **原始位置**：`src/vulnclaw/core/tool_registry.py:711` 与 `:715`（`sandbox_run` docstring）
- **结论（半句"为什么"）**：危险模式（`DANGEROUS_MODE=allow`）才会真正执行 `write/destructive` 动作，此时 `local` 后端等于**零隔离直接在宿主机上跑** —— 风险与收益完全不匹配；而 Docker 不可用时若还降回 local，就等于"隔离失败 → 取消隔离"，把最危险的动作放在最没有防护的地方执行。

## 现象

- 危险模式下 `sandbox_backend=local` ⇒ write/destructive 类工具直接在宿主机文件系统/网络上运行；
- Docker 不可用（本机虚拟化未启用）时原逻辑降级为 local 继续执行 ⇒ 危险动作照跑，只是没了隔离层。

## 根因

"降级"这条路径被无差别地应用在所有 `level` 上。对**只读**动作降级是对的（少一层隔离不影响安全，只影响纯净度）；对**写 / 破坏性**动作降级则把唯一的安全边界拆掉了。

## 反例 / 不这么做会怎样

- 危险动作一律拒绝（不管有没有 Docker）⇒ 危险模式这个能力直接作废（用户显式开的就是它）；
- 只读动作也要求 Docker ⇒ 本机无虚拟化环境下**常规扫描都跑不起来**，是不可接受的回归。

## 修法

按 `level` 分流：

- `level=read`：直接 local（无需隔离，省开销），Docker 不可用时**保持 fail-open 降级**，不影响常规扫描；
- `level in (write, destructive)`：
  - **危险模式下默认强制 docker 隔离**（用户显式配了非 local 的 `sandbox_backend` 时尊重其选择）；
  - **Docker 不可用时不再降级 local**，而是登记 unavailable 并返回 `(-1, "", "[UNAVAILABLE] …")` **拒绝执行**。

## 为什么这样修

- 分流的判据是"这个动作会不会改变宿主机状态"，而不是"隔离是否可用" ⇒ 安全边界由动作性质决定，不由环境能力决定；
- 拒绝时返回 `[UNAVAILABLE]` 前缀（与 MSF 等其它能力同口径）⇒ 上层能明确区分"被拒绝"与"执行失败"。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/tool_registry.py`：

```python
    """统一沙箱执行入口。

    - level=read：直接 local（无需隔离，省开销）。
    - level in (write,destructive)：
        · **危险模式（DANGEROUS_MODE=allow）下默认强制 docker 隔离**（2026-09-18 加固）——
          危险模式才会真正执行 write/destructive 动作，此时 local 后端等于"零隔离直接跑"，
          风险与收益不匹配。用户显式配了非 local 的 sandbox_backend 时尊重其选择。
        · 否则按 settings.sandbox_enabled 取 sandbox_backend。
      2026-09-20 收敛：**危险动作（write/destructive）在 Docker 不可用时不再降级 local**，
      而是登记 unavailable 并返回 `(-1, "", "[UNAVAILABLE] …")` 拒绝执行（local=零隔离真跑）。
      只读动作（read）保持 fail-open 降级，不影响常规扫描。
    backend 可显式指定（测试/未来协调器复用），None 时按 settings 推导。
    返回 (returncode, stdout, stderr)。
    """
```
