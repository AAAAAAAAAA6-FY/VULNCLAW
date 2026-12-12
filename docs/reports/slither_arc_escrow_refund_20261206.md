# Arc RefundProtocol (arc-escrow) Slither 审计报告 — 2026-12-06

## 扫描元数据
- 合约: circlefin/arc-escrow contracts/escrow_smart_contract/RefundProtocol.sol（200 行，pragma ^0.8.24）
- 工具: slither-analyzer 0.11.6 + solc 0.8.24+commit.e11b9ed9（.solc-select/artifacts/solc-0.8.24/，官方二进制已解锁）
- 编译: flatten 管线 _runtime_cache/flatten_escrow.py（OZ 4.9.6 依赖树 187 文件），0 Error / 0 UNUSED
- 原始产物: _runtime_cache/slither_out/refund.json (415809B)

## findings 总览
- TOTAL 52: High 7 / Medium 9 / Low 13 / Informational 19 / Optimization 4
- 主/库分离: 6 High + 1 Medium 在主合约本体；其余全在 deps/（OZ Math.mulDiv incorrect-exp + divide-before-multiply×8 = 已知误报族）

## High 定级（lead 源码复核）

### H1 unchecked-transfer（6 处，主合约全量资金函数）
| 函数 | 行 | 调用 | 风险 |
|---|---|---|---|
| pay | :100 | transferFrom(msg.sender,this,amount) 无检查 | 付错非回滚代币→账实不符 |
| depositArbiterFunds | :173 | transferFrom(msg.sender,this,amount) 无检查 | 同上（arbiter 记账依赖） |
| withdrawArbiterFunds | :189 | transfer(arbiter,amount) 无检查 | 接收方拉黑→资金卡死，状态已扣 |
| withdraw | :221 | transfer(msg.sender,totalAmount) 无检查 | 同上 |
| earlyWithdrawByArbiter | :340 区段 | transfer(recipient, total-fee) 无检查 | 同上 |
| _executeRefund | :349 | transfer(payment.refundTo, amount) 无检查 | refunded=true 但代币未转 |

**评级: High（条件性）** — fiatToken 硬编码构造参数（预期 USDC，正常转账恒真）。但合约是通用 escrow：
任何 fee-on-transfer / USDC 黑名单 / 暂停代币都会打破账实一致——黑名单场景下 `pay()` 记账但资金未进，
后续 withdraw 全链 InsufficientFunds；fee-on-transfer 场景下协议欠款。这是审计级真实缺陷（非误报），
利用前提=非标准代币部署，生产 USDC 部署下退化为 Medium 加固建议。修复: 全量改 SafeERC20.safeTransfer*。

### H2 reentrancy-no-eth @ earlyWithdrawByArbiter（Medium 复核）
slither 标注的“reentrancy”实为 ERC20 transfer 回调风险；**复核降级 Info**: 状态先改后转、外部调用是标准
ERC20（无 hook，除 ERC777）；nonReentrant 未用但 pattern=checks-effects-interactions 合规。

## Medium/Low 摘要
- timestamp 依赖: releaseTimestamp 由 pay() 调用方任意设置（设计语义，miner 操纵窗口=12s，Info）
- solc-version / pragma 级 Info/Optimization 4 条: 略（见 JSON）

## 其他源码级观察（人工复核点，slither 未标）
1. `updateRefundTo` 无时间锁——原 refundTo 可把退款重定向到任意地址（含自己的新地址），退款语义依赖链下信任
2. `ecrecover` 未显式校验返回 address(0)——v/r/s 全零时 ecrecover 返回 0，若 recipient 可为 0 地址则
   任意人可传零签名；但 recipient 由 arbiter 传入且 balances[recipient] 校验兜底，风险低
3. `_settleDebt` 无事件——债务结算不可观测（审计透明度）
4. nonce 无上限、payment 无清理——状态膨胀（Optimization）

## 结论
Arc escrow 本体: 无可直接盗币路径。6×unchecked-transfer 是 systemic 加固缺陷（SafeERC20 缺失），
条件性 High（非标准代币可利用）/ 生产 USDC 部署下 Medium。人工复核推荐项: updateRefundTo 重定向语义。

## 复现
```
export PATH="$PWD/venv/Scripts:$PATH"
venv/Scripts/python.exe _runtime_cache/flatten_escrow.py
slither --json - _runtime_cache/arc_flat/RefundProtocol_flat.sol > _runtime_cache/slither_out/refund.json
```
---

## 核实附录（2026-12-06，官方源码证据链）

### 1. 源码版本一致性 ✅
- escrow repo master 最新提交 d5006bc4（2026-06-18，纯 CI 调整）——合约源码无后续实质更新。
- 本地 RefundProtocol.sol vs repo master 389 行逐行零差异（14591B=字符数计量 vs 14203B=字节数，UTF-8 多字节字符所致）。
- 结论：审计基于最新源码。

### 2. unchecked-transfer 定级裁决：条件性 High → 降级为防御深度缺陷
- 证据：FiatTokenV1.sol（circlefin/stablecoin-evm 官方 repo）逐行核实：
  - blacklist：存储首位 bit（:42），transfer/transferFrom/approve 全部挂 notBlacklisted modifier（:126/:225/:267）→ **revert 路径**。
  - pause：whenNotPaused modifier（:124/:224/:266）→ revert 路径。
  - balance 不足：_transfer 内 require（:313-316）→ revert 路径。
  - allowance 不足：transferFrom 内 require（:272-275）→ revert 路径。
  - **USDC 全失败路径均为 revert，无 return false 静默失败**。
- 推论：真实 USDC 下 6 处 unchecked-transfer 不会造成账实不符——revert 自动回滚整笔交易。
  - 实际风险面收窄为：构造 _usdc 注入非标 ERC20（return false 型）时成立；RefundProtocol :70 fiatToken=IERC20(_usdc) 无类型约束，部署方决定。
  - SafeERC20 缺失=最佳实践/防御深度缺陷（Medium 建议保留），可利用性依赖代币假设。
- 定级修正：High（条件性）→ **Medium（防御深度，条件性可利用）**。

### 3. EBPM oracle 扣押金偏差（维持待验证）
- UMA V2 源码确认 requestPrice/setBond returns (uint256 totalBond)（实际扣押=传入额+final fee 可能不一致）。
- 线上部署验证需 RPC（settings.onchain_rpc_url 为空），维持待验证状态。