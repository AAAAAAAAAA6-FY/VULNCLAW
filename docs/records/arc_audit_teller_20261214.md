# USYC Teller 会计面安全审计报告（Scope B）

- 审计对象：Arc / Circle USYC 主网已验证源码（`_runtime_cache/arc_verified_src/`）
- TAG：`teller`
- 审计范围（只读）：Teller.sol（711 行）、DaylightSavingsCalendar.sol、DaylightSavingsLibrary.sol、BokkyPooBahsDateTimeLibrary.sol、Math.sol（OZ v4.8）、IOracle.sol、IAggregatorV3.sol；为确认调用面另读了同目录的 constants.sol / errors.sol / types.sol / IToken.sol / Access.sol / RolesAuthority.sol / Ownable.sol / SafeERC20.sol / YieldCoin.sol / ERC20.sol（USYC）
- 方法：逐行阅读 + BigInt 复算（OZ Math.mulDiv 512-bit 语义复刻）+ DST blob 二进制解码复算；未执行任何网络请求、未跑测试、未改动任何 src/tests/docs 文件
- 局限：Oracle 实现合约（`IOracle` 的具体实现）**不在**本批已验证源码中，因此“预言机返回负值/零值”的**可达性**只能推测；但 Teller 侧缺少校验这一**代码事实**是确定的。Circle 内部运营参数（费率、限额、afterHourTrading 实际取值）不可见，量化影响以公式化给出。

---

## 结论摘要

| # | 标题 | 严重度 | 位置 | 置信度 |
|---|---|---|---|---|
| F-01 | 预言机负价格使 `withdraw()` 以 1 份额换走全额资产 | High | Teller.sol:464 / 243-254 | 确定(代码)/推测(可达) |
| F-02 | 默认费率哨兵 `type(uint64).max` 未被兑现，实际抽费 15.57% | High | Teller.sol:381-395 | 确定 |
| F-03 | 赎回额度按净额计、实际出金按毛额计，额度被绕过 | Medium | Teller.sol:245-247, 471-485 | 确定 |
| F-04 | `setFees` 注释写 bps、实现按“百分数×1e18”解释 → 误配即零费率 | Medium | Teller.sol:644-657 | 确定 |
| F-05 | 预言机零价格导致 deposit/withdraw/maxRedeem 全部 Panic(0x12) | Medium | Teller.sol:367,432,446,464,512 | 确定 |
| F-06 | `_eT(updatedAt)` 用“当前”DST 偏移换算历史时间戳 → 每日 1 小时误判“今日已更新” | Medium | Teller.sol:354,571-582 | 确定 |
| F-07 | 赎回/提款价用 `latestRoundData`，申购价用 `mintPrice()`(可能 nextPrice) → 同窗口价格不对称 | Medium | Teller.sol:345 vs 371/463/477 | 确定 |
| F-08 | 无 staleness 校验；`updatedAt==0` 时 `_eT` 下溢 revert | Medium | Teller.sol:345,354,571 | 确定 |
| F-09 | DST 日历“结束时刻”为 07:00Z，比法定回拨瞬间晚 1 小时 | Low | DaylightSavingsCalendar.sol:12-37 | 确定 |
| F-10 | `_oracleScale = 10 ** oracle.decimals()` 无边界校验 | Low | Teller.sol:165,612 | 确定 |
| F-11 | 日限额按 UTC 日切桶，价格/盘后窗口按 ET → 一晚可消耗两个额度桶 | Low | Teller.sol:553-556 vs 342-364 | 确定 |
| F-12 | withdraw/redeem 未校验资产接收方资格（只校验份额代币） | Low | Teller.sol:265,283 | 推测 |
| F-13 | `sweep()` 可把任意代币从任意 treasury 搬走，绕过额度与销毁会计（特权） | Low | Teller.sol:528-541 | 确定 |
| F-14 | 无重入锁；`_inbound` 先外部转账后铸份额（CEI 反序） | Low | Teller.sol:184-187 | 推测 |
| F-15 | `Limit` 默认 0 = “用默认”，而默认 0 = “禁止一切申赎”，且无“无限”哨兵 | Info | Teller.sol:402-419 | 确定 |
| F-16 | 事件单位混用：price 为预言机精度、assets/shares 为代币精度；负价以 uint256 巨值上链 | Info | Teller.sol:203,240,270,288 | 确定 |
| F-17 | `depositWithPermit` 的 Deposit 事件 caller 字段错记为 receiver | Info | Teller.sol:202,224 | 确定 |
| F-18 | 2124 年起 `mintPrice()` 因 `YearNotFound` 永久 revert（100 年后 DoS） | Info | DaylightSavingsLibrary.sol:38 | 确定 |

---

## 逐条发现

### F-01 预言机负价格使 `withdraw()` 以 1 份额换走全额资产

- 严重度：**High**
- 涉及文件与行号：`USYC_mainnet_impl__src__core__tellers__Teller.sol:455-465`（价格换算）、`:243-254`（出金）、`:256-271`（入口）
- 置信度：**确定**（代码逻辑与数值结果已复算）；**推测**（预言机返回负值的可达性，Oracle 实现不在本批源码）

代码片段：

```solidity
455:    function previewWithdrawData(address account, uint256 assets)
...
461:        fee = assets.mulDiv(redemptionFeeRate(account), HUNDRED_PCT, Math.Rounding.Up);
462:        assets += fee;
463:        (, price,,,) = oracle.latestRoundData();
464:        shares = assets.mulDiv(_oracleScale, uint256(price), Math.Rounding.Up);
```

```solidity
243:    function _outbound(address account, uint256 assets, uint256 shares, uint256 fee, address receiver) internal virtual {
...
249:        share.burn(account, shares);
250:
251:        address treasury_ = treasury(account);
252:        asset.safeTransferFrom(treasury_, receiver, assets);
253:        if (fee > 0) asset.safeTransferFrom(treasury_, feeRecipient, fee);
254:    }
```

为什么是问题（可达路径）：

1. `oracle.latestRoundData()` 返回 `int256 price`，全流程**没有任何 `price > 0` 校验**（Teller.sol:345 / 371 / 463 / 477 / 510 均直接 `uint256(price)`）。
2. 当 `price < 0` 时，`uint256(price)` 为二补码巨值 `2^256-1`。`Math.mulDiv` 的快速路径（`prod1 == 0`，见 Math.sol:73-75）执行 `prod0 / denominator` 得 0；`Rounding.Up` 分支（Math.sol:147-149）因 `mulmod(x,y,denominator) > 0` 再 +1。
3. 复算结果（OZ mulDiv 512-bit 语义逐位复刻）：

| 请求 assets | 实际销毁 shares | treasury 出金 |
|---|---|---|
| 1,000,000 (1 USDC) | **1** | 1,000,000 |
| 1,000,000,000 (1000 USDC) | **1** | 1,000,000,000 |
| 100,000,000,000,000 | **1** | 100,000,000,000,000 |

4. 因此 `withdraw()` 在负价下**只销毁 1 份额**即可换走全额资产（`Teller.sol:261` 的 `shares == 0` 检查因 shares=1 而放行），赎回端 `redeem()` 因资产数额变成天文数字而 `safeTransferFrom` 余额不足回滚，故**唯一可利用路径是 `withdraw()`**。
5. 可达性：`Teller.setOracle()`（Teller.sol:604-613）允许管理员换成任意 `IOracle`；`IOracle` 继承 `IAggregatorV3`，其 `transmit(uint256 _answer, uint256 _updatedAt)`（IAggregatorV3.sol:27）允许上链任意答案，接口层**不保证正数**；`IOracle.nextPrice()`（IOracle.sol:33）返回 `int256`，同样可为负。

修复建议：在所有取价点统一加正数与合理性校验，例如

```solidity
function _requireValidPrice(int256 price) internal pure {
    if (price <= 0) revert BadPrice();               // 0 / 负数一律拒绝
}
```
并在 `mintPrice()`、`convertToAssets()`、`previewWithdrawData()`、`previewRedeemData()`、`maxRedeem()` 的取价后立即调用；同时对 `uint256(price)` 的转换加 `SafeCast.toUint256` 式检查（负值直接 revert），避免任何依赖二补码回绕的隐式行为。

---

### F-02 默认费率哨兵 `type(uint64).max` 未被兑现，实际抽费 15.57%

- 严重度：**High**
- 涉及文件与行号：`Teller.sol:375-395`（费率解析）、`:427-429`（申购侧）、`:480-484`（赎回侧）；常量见 `src/config/constants.sol:20-22`
- 置信度：**确定**（公式复算已验证）

代码片段：

```solidity
378:     *      If rate is set to type(uint64).max, then fee rate is 0
379:     * @return rate the rate to be charged
380:     */
381:    function subscriptionFeeRate(address account) public view virtual returns (uint256 rate) {
382:        if ((rate = feeSchedule[account].subscribe) == 0) rate = feeSchedule[address(0)].subscribe;
383:        else if (rate == type(uint64).max) return 0;
384:    }
```

```solidity
427:        fee = subscriptionFeeRate(account);
428:        uint256 netAssets = fee > 0 ? assets.mulDiv(HUNDRED_PCT, HUNDRED_PCT + fee) : assets;
429:        fee = assets - netAssets;
```

为什么是问题：

- 哨兵 `type(uint64).max` 的“免收费”语义**只对单个账户的费率生效**（第 383/394 行的 `else if` 分支）；当**默认费率**（`feeSchedule[address(0)]`）被设为 `type(uint64).max` 时，未单独配置费率的账户走第 382 行分支拿到 `type(uint64).max`，**没有再走免收分支**，该值被当作普通费率代入第 428 行。
- 数值复算（`HUNDRED_PCT = 100e18`，即费率单位为“百分数×1e18”）：`rate = 2^64-1 = 18446744073709551615` → 相当于 18.446744%；代入 `netAssets = assets * 1e20 / (1e20 + 1.8446744e19)` 得净额占毛额 **84.4261%**，即**有效抽费 15.5739%**（100 万 USDC 申购中有 155,738.718004 USDC 被划给 feeRecipient）。
- 文档 `Teller.sol:378`/`389` 明示 “If rate is set to type(uint64).max, then fee rate is 0”，运营方按文档执行 `setFees(address(0), type(uint64).max, type(uint64).max)`（Teller.sol:650-658）即触发本问题——**这是一条按文档操作的可达路径**，影响全部未单独配费的投资者。

修复建议：把哨兵判断提到合并之后，两个分支统一处理：

```solidity
function subscriptionFeeRate(address account) public view virtual returns (uint256 rate) {
    rate = feeSchedule[account].subscribe;
    if (rate == 0) rate = feeSchedule[address(0)].subscribe;   // 未单独配置 → 默认
    if (rate == type(uint64).max) return 0;                    // 哨兵在合并后统一判定
}
```
并补充“默认费率 + 单账户费率”的单元测试矩阵。

---

### F-03 赎回额度按净额计、实际出金按毛额计 → 每日赎回额度被绕过

- 严重度：**Medium**
- 涉及文件与行号：`Teller.sol:243-254`、`:471-485`（previewRedeemData）、`:414-419`
- 置信度：**确定**

代码片段：

```solidity
243:    function _outbound(address account, uint256 assets, uint256 shares, uint256 fee, address receiver) internal virtual {
244:        uint256 today = todayTimestamp();
245:        uint256 remaining = redemptionLimitRemaining(account, today);
246:        if (remaining < assets) revert LimitExceeded();
247:        redemption[account][today] += assets;
248:
249:        share.burn(account, shares);
250:
251:        address treasury_ = treasury(account);
252:        asset.safeTransferFrom(treasury_, receiver, assets);
253:        if (fee > 0) asset.safeTransferFrom(treasury_, feeRecipient, fee);
254:    }
```

为什么是问题：

- `previewRedeemData`（Teller.sol:471-485）返回的 `assets` 是**扣除手续费后的净额**：`assets = shares.mulDiv(price, scale)` → `netAssets = assets*100/(100+fee)` → `assets -= fee`（第 484 行）。
- 第 246/247 行用**净额**与每日赎回上限比较并累加 `redemption[account][today]`。
- 但第 252+253 行实际从 treasury 转出的是 `净额 + 手续费 = 毛额`。
- 复算（费率 2.5%）：额度桶记 975,609,756，treasury 实出 1,000,000,000，**每笔少记 2.439%**，可无限循环直到额度桶用尽——即**日赎回上限可被超发约 2.44%**（费率越高绕过越多）。
- 同类不一致：`withdraw` 路径第 462 行把手续费**加到 assets 上**，第 247 行记的是毛额，但第 252+253 行实出的是毛额+手续费，仍比额度桶多出手续费部分；两条路径的“额度口径”彼此还不统一。

修复建议：统一以**毛额（treasury 实际流出）**计量额度，例如在 `_outbound` 中改记 `redemption[account][today] += assets + fee;` 并用同一口径做 `remaining` 比较；或在 `previewRedeemData` 中同时返回 gross 与 net，由 `_outbound` 以 gross 记账。

---

### F-04 `setFees` 注释写 bps、实现按“百分数×1e18”解释 → 误配即零费率

- 严重度：**Medium**
- 涉及文件与行号：`Teller.sol:642-658`；`src/config/constants.sol:20-22`
- 置信度：**确定**

代码片段：

```solidity
642:    /**
643:     * @notice Sets fees for subscribing and redeeming
644:     * @dev fees are in bps, 18 decimals, max fee is 2.5%
645:     *      to set default fees, use address(0) for _account
...
650:    function setFees(address _account, uint64 _subscribe, uint64 _redeem) external {
...
657:        feeSchedule[_account] = FeeSchedule(_subscribe, _redeem);
658:    }
```

```solidity
20: /// @dev Fees are 18-decimal places. For example: 20 * 10**18 = 20%
21: uint256 constant FEE_MULTIPLIER = 10 ** 18;
22: uint256 constant HUNDRED_PCT = 100 * FEE_MULTIPLIER;
```

为什么是问题：

- constants.sol 的口径是 **“百分数 × 1e18”**（`20 * 10**18 = 20%`），而 Teller.sol:644 的注释说的是 **bps**（25 bps = 0.25%）。两者相差 100 倍。
- 实现按 constants 口径解释：`rate = 25`（运营方按 25bps 填）代入 `netAssets = assets*1e20/(1e20+25)`，有效费率约 **0.000025%**，几乎等于**零费率**——平台手续费收入归零且投资者零成本交易，而接口与文档均不会报错（`setFees` 无任何上下界校验）。
- 反向误配（按百分数填 25 却期望 25bps）同样存在。
- 该处还缺少上界校验：`setFees` 允许 `_subscribe/_redeem` 任意大，无 `rate <= HUNDRED_PCT` 检查。

修复建议：统一单位并在代码与注释中显式声明（例如统一为 bps 或统一为“百分数×1e18”），并在 `setFees` 中加 `require(rate <= HUNDRED_PCT)` 与哨兵值白名单；同时在事件 `FeesSet`（Teller.sol:655）中带上单位标注。

---

### F-05 预言机零价格导致 deposit/withdraw/maxRedeem 全部 Panic(0x12)

- 严重度：**Medium**
- 涉及文件与行号：`Teller.sol:366-368, 421-433, 439-449, 455-465, 509-515`
- 置信度：**确定**

代码片段：

```solidity
366:    function convertToShares(uint256 assets) public view virtual returns (uint256 shares) {
367:        shares = assets.mulDiv(_oracleScale, uint256(mintPrice()));
368:    }
...
431:        price = mintPrice();
432:        shares = netAssets.mulDiv(_oracleScale, uint256(price));
```

```solidity
509:    function maxRedeem(address account) public view virtual returns (uint256 maxShares) {
510:        (, int256 price,,,) = oracle.latestRoundData();
511:        maxShares =
512:            totalAssets(account).min(redemptionLimitRemaining(account, todayTimestamp())).mulDiv(_oracleScale, uint256(price));
```

为什么是问题：

- `uint256(price)` 在 `price == 0` 时成为 **0 分母**：`Math.mulDiv` 快速路径 `prod0 / denominator`（Math.sol:73-75）触发 Solidity `Panic(0x12)`（除零），而非可识别的业务错误。
- 受影响入口：`deposit()`（第 432 行分母=price）、`withdraw()`（第 464 行）、`convertToShares`（第 367 行）、`maxRedeem`（第 512 行）、`previewMintData`（第 446 行会先因 `assets==0` 抛 `ZeroAssets`，属优雅回滚）。
- 预言机一旦返回 0（初始化未完成、round 未提交、异常回传），**全部申购/赎回链路直接 Panic**，属于不可预期的 DoS 与可观测性缺失（错误信息无业务语义）。
- 对比 `redeem()`：`previewRedeemData` 第 478 行得到 `assets = 0` → 第 280 行 `ZeroAssets` 优雅回滚，说明零值在各路径的处理**不一致**。

修复建议：统一在取价后调用 `if (price <= 0) revert BadPrice();`（并定义 `error BadPrice();`），杜绝任何以价格作分母的路径。

---

### F-06 `_eT(updatedAt)` 用“当前”DST 偏移换算历史时间戳 → 每日 1 小时误判

- 严重度：**Medium**
- 涉及文件与行号：`Teller.sol:342-364`、`:571-582`、`:561-566`
- 置信度：**确定**（数值复算已验证）

代码片段：

```solidity
353:        uint256 currentTime = _eT(block.timestamp);
354:        (uint256 updatedY, uint256 updatedM, uint256 updatedD) = _eT(updatedAt).timestampToDate();
355:        (uint256 nowY, uint256 nowM, uint256 nowD) = currentTime.timestampToDate();
356:
357:        // if price was not updated today OR in after hour trading, then use next price
358:        if (
359:            updatedY != nowY || updatedM != nowM || updatedD != nowD || currentTime.getHour() > afterHourH
360:                || (currentTime.getHour() == afterHourH && currentTime.getMinute() >= afterHourM)
361:        ) {
362:            price = oracle.nextPrice();
363:        }
```

```solidity
571:    function _eT(uint256 timestamp) internal view virtual returns (uint256) {
572:        // Adjusts datetime to US Eastern Time
573:        return timestamp - _etOffset();
574:    }
...
580:    function _etOffset() internal view virtual returns (uint256) {
581:        return isDST() ? 4 hours : 5 hours;
582:    }
```

为什么是问题：

- `_etOffset()` 依赖 `isDST()`（Teller.sol:561-566），而 `isDST()` 只看 **`block.timestamp`（当前时刻）**。因此第 354 行把**历史**时间戳 `updatedAt` 用**当前**的 DST 偏移换算。
- 复算：`updatedAt = 2024-07-01T03:30Z`（真实 ET = 2024-06-30T23:30 EDT，偏移 4h）→ 代码用偏移 5h 换算得 `2024-06-30T22:30`，**整整差 1 小时**。
- 后果：当预言机更新时间落在真实 ET 00:00–01:00（夏令时期间）时，代码算出的日期会**退到前一天**（或冬令时期间推到后一天），第 359 行 `updatedD != nowD` 成立 → **误判“今日未更新”**，从而用 `oracle.nextPrice()` 替代刚刚发布的价格。该窗口每天存在 1 小时，且方向不确定（可能提前一天用 nextPrice，也可能迟一天）。
- 同一 bug 也影响 `updatedAt` 落在窗口内时的“是否今天更新”边界判定，属典型 off-by-one。

修复建议：换算历史时间戳时，应按**该时间戳自身**的年份查 DST 表，而不是用当前偏移：

```solidity
function _eT(uint256 timestamp) internal view virtual returns (uint256) {
    uint256 year = timestamp.getYear();
    (uint256 start, uint256 end) = dst.getTimestamps(year);
    bool inDst = timestamp >= start && timestamp < end;
    return timestamp - (inDst ? 4 hours : 5 hours);
}
```

---

### F-07 赎回/提款用 `latestRoundData`，申购用 `mintPrice()`（可能 nextPrice）→ 同窗口价格不对称

- 严重度：**Medium**
- 涉及文件与行号：`Teller.sol:342-364` vs `:370-373`、`:455-465`、`:471-485`
- 置信度：**确定**

代码片段：

```solidity
342:    function mintPrice() public view virtual returns (int256 price) {
...
362:            price = oracle.nextPrice();
...
366:    function convertToShares(uint256 assets) public view virtual returns (uint256 shares) {
367:        shares = assets.mulDiv(_oracleScale, uint256(mintPrice()));
368:    }
369:
370:    function convertToAssets(uint256 shares) public view virtual returns (uint256 assets) {
371:        (, int256 price,,,) = oracle.latestRoundData();
372:        assets = shares.mulDiv(uint256(price), _oracleScale);
373:    }
```

为什么是问题：

- **申购侧**（`previewDepositData` 第 431 行、`previewMintData` 第 445 行）用 `mintPrice()`：当盘后或当日未更新时会切到 `oracle.nextPrice()`（Teller.sol:358-363）。
- **赎回侧**（`previewWithdrawData` 第 463 行、`previewRedeemData` 第 477 行）以及 `convertToAssets`（第 371 行）、`maxRedeem`（第 510 行）**一律用 `latestRoundData()` 的旧价**。
- 因此在同一交易窗口内，申购按“下一期价格”、赎回按“当期（可能是昨日的）价格”，且 `convertToShares`/`convertToAssets` 两个换算函数互不自洽（一个含 nextPrice 逻辑，一个不含）——第三方集成方按 `convertToAssets` 预估赎回量会系统性偏差。
- 一旦预言机当日未更新（见 F-08），赎回将以一个**任意陈旧**的价格结算，而申购已经用上 nextPrice，两侧净值基准不一致。

修复建议：统一价格来源策略——要么全部使用 `mintPrice()`（并显式区分买卖价），要么为赎回侧也定义“赎回价”函数（同样做当日/盘后判断），并在 `convertToAssets` 中复用同一函数，避免出现两套价格语义。

---

### F-08 无 staleness 校验；`updatedAt == 0` 时 `_eT` 下溢 revert

- 严重度：**Medium**
- 涉及文件与行号：`Teller.sol:342-364`、`:571-574`
- 置信度：**确定**

代码片段：

```solidity
343:        // current price in terms of USD
344:        uint256 updatedAt;
345:        (, price,, updatedAt,) = oracle.latestRoundData();
...
353:        uint256 currentTime = _eT(block.timestamp);
354:        (uint256 updatedY, uint256 updatedM, uint256 updatedD) = _eT(updatedAt).timestampToDate();
```

为什么是问题：

- 代码只用 `updatedAt` 做“是否今天更新”的比较，**从不检查价格有多旧**（无 `block.timestamp - updatedAt` 的最大陈旧阈值），也没有检查 `updatedAt != 0`、`answeredInRound >= roundId`。
- 当 `updatedAt == 0`（预言机尚未提交任何 round，Chainlink 风格接口允许返回 0）：第 354 行 `_eT(0) = 0 - _etOffset()` 触发**算术下溢 Panic(0x11)**，而非业务错误——所有调用 `mintPrice()` 的路径（deposit / mint / convertToShares / preview*）整体不可用。
- 反过来，若预言机**长期停更**（updatedAt 停留在过去某日），代码不会报错，只会按陈旧价格/nextPrice 结算赎回（见 F-07），且没有任何事件或告警。

修复建议：加入最小陈旧度与有效性校验，例如

```solidity
if (updatedAt == 0 || block.timestamp - updatedAt > MAX_PRICE_AGE) revert StalePrice();
```
并对 `answeredInRound < roundId` 的 round 拒绝使用（Chainlink 惯用检查）。

---

### F-09 DST 日历“结束时刻”为 07:00Z，比法定回拨瞬间晚 1 小时

- 严重度：**Low**
- 涉及文件与行号：`DaylightSavingsCalendar.sol:10-38`；解码逻辑 `DaylightSavingsLibrary.sol:37-45`
- 置信度：**确定**（blob 已二进制解码逐对复核）

代码片段：

```solidity
12:             hex"005cab7001967070023c8d7003765270041c6f700556347005fc517007361670"
13:             hex"07e56df0091f32f009c54ff00aff14f00ba531f00cdef6f00d8513f00ebed8f0"
...
37:             hex"bc771070bdb0d570"
```

```solidity
37:    function getTimestamps(DaylightSavingsCalendar dst, uint256 year) internal view returns (uint256 start, uint256 end) {
38:        if (year < 2023 || year > 2123) revert YearNotFound();
...
44:            end := add(and(pair, END_BIT_MASK), EPOCH_START)
45:        }
46:    }
```

为什么是问题：

- 我按 `DaylightSavingsLibrary` 的编码规则（STOP 字节 + 每对 8 字节，秒数相对 `EPOCH_START = 1672531200`）把整段 blob 解码复核：**101 对，恰好覆盖 2023–2123 年**（2023+i 的第 i 对），无截断、无多余字节；101 对的起始日均为**周日 07:00Z**（符合“2:00 EST 开始”）。
- 但**结束时刻**同样取 07:00Z：2024 年结束值 = `2024-11-03T07:00:00Z`，而美国法定回拨瞬间是 **2024-11-03T06:00:00Z**（2:00 EDT → 1:00 EST，EDT=UTC-4，故 2:00 EDT = 06:00Z）。差 **1 小时**；101 对**全部**如此（已逐对检查：起始/结束均为周日 07:00Z、跨度均 238 天）。
- 影响：`isDST()`（Teller.sol:561-566）在回拨日 **[06:00Z, 07:00Z)** 这一小时仍返回 true，`_etOffset()` 仍给 4 小时，而真实本地时已回拨到 EST（偏移应为 5 小时）→ 该小时内算出的 ET 墙钟时间比真实**快 1 小时**。
- 直接后果有限（该窗口对应真实 ET 凌晨 1 点，与常规盘后阈值不重合），但 `isDST()` 是 Teller 的 **public view**，任何依赖它的下游（含非 Circle 的集成方）都会得到错误结果；同时这 1 小时的偏移误差会在 F-06 描述的历史时间戳换算中进一步放大。

修复建议：若采用“2:00 本地钟”语义，结束值应为回拨后的 **06:00Z**（或明确改为“07:00Z = EST 2:00”的另一种约定并在文档中写明），并补一条断言测试：对 2023–2123 每一年，`start` 与 `end` 必须分别落在 3 月/11 月的第 2/1 个周日且为 07:00Z / 06:00Z。

---

### F-10 `_oracleScale = 10 ** oracle.decimals()` 无边界校验

- 严重度：**Low**
- 涉及文件与行号：`Teller.sol:165`、`:612`
- 置信度：**确定**

代码片段：

```solidity
164:        oracle = IOracle(config.oracle);
165:        _oracleScale = 10 ** oracle.decimals();
...
611:        oracle = IOracle(_oracle);
612:        _oracleScale = 10 ** oracle.decimals();
```

为什么是问题：

- `decimals()` 返回 `uint8`（IAggregatorV3.sol:6），代码未校验其取值范围：
  - 若 `decimals() == 0` → `_oracleScale = 1`，所有价格换算（`assets.mulDiv(_oracleScale, price)`、`shares.mulDiv(price, _oracleScale)`）出现 **10^8 量级**的会计错误（因为预言机价格通常以 1e8 标度）；
  - 若 `decimals() >= 78` → `10 ** decimals` 溢出 → `setOracle()` 整笔回滚（升级后可用性风险），若发生在 `initialize` 则代理永远无法初始化。
- 初始化时也没有校验 **预言机精度与资产/份额精度的一致性**（第 162 行只校验了 `asset.decimals() == share.decimals()`）。

修复建议：`require(oracle.decimals() > 0 && oracle.decimals() <= 18)`，并在 `setOracle` 中同样校验；必要时把 `_oracleScale` 改为 `immutable` 或在升级中做兼容性断言。

---

### F-11 日限额按 UTC 日切桶，价格/盘后窗口按 ET → 一晚可消耗两个额度桶

- 严重度：**Low**
- 涉及文件与行号：`Teller.sol:553-556` vs `:342-364`、`:178-181`、`:244-247`
- 置信度：**确定**

代码片段：

```solidity
553:    function todayTimestamp() public view returns (uint256) {
554:        (uint256 year, uint256 month, uint256 day) = block.timestamp.timestampToDate();
555:        return DateTimeUtil.timestampFromDate(year, month, day);
556:    }
```

为什么是问题：

- `todayTimestamp()` 用 **UTC** 日界（BokkyPooBahsDateTimeLibrary.sol:109-125，纯 UTC 往返，无 DST 影响，本身正确）；而 `mintPrice()` 的“当日/盘后”判断用 **ET** 墙钟（第 353-361 行）。
- 二者叠加产生错位：ET 盘后窗口为 17:00–24:00 ET，对应 UTC 21:00/22:00–04:00/05:00，**横跨两个 UTC 日**。因此一个账户可以在 ET 的同一个交易夜内消耗**两个** `subscription[account][today]` / `redemption[account][today]` 额度桶（UTC 日切换前后各一次）。
- 影响：日限额是以“自然日”为口径的风控，跨口径错位会让风控统计与实际出金脱节；同时“是否今日更新”的判断与额度桶不同源，运营对账难以解释。

修复建议：额度桶与交易时段使用同一时区口径（例如统一用 ET 日界：`_eT(block.timestamp)` 取日期后再转回当天 ET 00:00 的 UTC 时间戳作为桶键），并在事件里同时带 UTC 与 ET 日期。

---

### F-12 withdraw/redeem 未校验资产接收方资格（只校验份额代币）

- 严重度：**Low**
- 涉及文件与行号：`Teller.sol:263-265`、`:282-283`；`Access.sol:82-92`
- 置信度：**推测**（取决于运营方对“接收 USDC”是否要求 entitlement）

代码片段：

```solidity
263:        _spendAllowance(account, shares);
264:        _assertPermission(msg.sender);
265:        _assertCanReceive(address(share), account, receiver);
...
282:        _assertPermission(msg.sender);
283:        _assertCanReceive(address(share), account, receiver);
```

为什么是问题：

- 第 265/283 行校验的是**份额代币**（USYC）的转账能力（`Access._assertCanCall(account, receiver, share, transfer selector)`），但第 252 行实际把**底层资产**（USDC）转给 `receiver`。接收方是否被允许接收底层资产**没有任何检查**。
- 与申购侧对称性比较：`deposit` 的 `_assertCanReceive(address(share), receiver)`（第 198 行）同样只管份额；即整条链路上“谁能收 USDC”从不被校验。
- 若运营方的黑名单/白名单语义要求对底层资产接收方也做 entitlement（`ROLE_*` 体系在 `constants.sol:26-37` 中已定义多类角色，包括 `ROLE_RESERVES`/`ROLE_ENTITLEMENTS`），则这是**资格校验绕过**（把 USDC 送到本应受限的地址）。

修复建议：对接收底层资产的 `receiver` 追加资产侧的 entitlement 校验（如 `authority.canCall(receiver, address(asset), IERC20.transfer.selector)`），或明确文档化“USYC 份额资格即 USDC 接收资格”，并与 F-16 的事件口径一并审计。

---

### F-13 `sweep()` 可把任意代币从任意 treasury 搬走，绕过额度与销毁会计（特权）

- 严重度：**Low**
- 涉及文件与行号：`Teller.sol:521-541`
- 置信度：**确定**（代码事实；是否构成问题取决于对 fund admin 的信任假设）

代码片段：

```solidity
528:    function sweep(address token, address account, uint256 amount, address recipient) external virtual {
529:        if (amount == 0) revert BadAmount();
530:
531:        _assertFundAdmin();
532:
533:        if (!authority.doesUserHaveRole(recipient, ROLE_RESERVES)) revert NotPermissioned();
534:
535:        address treasury_ = account == address(this) ? address(this) : treasury(account);
536:
537:        if (treasury_ == address(this)) IToken(token).safeTransfer(recipient, amount);
538:        else IToken(token).safeTransferFrom(treasury_, recipient, amount);
539:
540:        emit Sweep(token, treasury_, amount, recipient);
541:    }
```

为什么是问题：

- `token` 参数**不受任何白名单约束**：可传 `asset`（USDC）地址，从而把某个账户 treasury 中的底层资产直接搬给 `ROLE_RESERVES` 地址，**不消耗任何赎回额度、不销毁任何份额**——即绕过 Teller 的全部赎回会计与额度风控。
- `account` 参数也不受限：可为任意账户指定 treasury，跨账户搬走他人资金到 RESERVES 地址（`treasury(account)` 见第 308-310 行；`setTreasury` 第 620-626 行同样允许把账户资金指向任意地址，且**未做零地址/合约类型校验**）。
- 影响面被 `_assertFundAdmin()`（Teller.sol:531）与 `ROLE_RESERVES` 收件人限制所约束，因此列为 Low/特权风险；但“特权账号可绕过用户级额度与份额销毁”这一事实应显式记录在风险台账中。

修复建议：`sweep` 增加 `token == address(asset) || token == address(share)` 的显式白名单，并对 `account` 参数要求其为 msg.sender 或受额度约束的账户；对搬走底层资产的行为强制同步销毁等值份额，或在事件中标注为“绕过额度”以便监控告警。

---

### F-14 无重入锁；`_inbound` 先外部转账后铸份额（CEI 反序）

- 严重度：**Low**
- 涉及文件与行号：`Teller.sol:177-188`、`:243-254`
- 置信度：**推测**（当前对手方均为受信合约，未发现可利用路径）

代码片段：

```solidity
177:    function _inbound(address account, uint256 assets, uint256 shares, uint256 fee, address receiver) internal virtual {
...
184:        asset.safeTransferFrom(account, treasury_, assets - fee);
185:        if (fee > 0) asset.safeTransferFrom(account, feeRecipient, fee);
186:
187:        share.mint(receiver, shares);
188:    }
```

为什么是问题：

- 全仓检索未发现 `ReentrancyGuard`/`nonReentrant`（`_runtime_cache/arc_verified_src/` 下无匹配），Teller 的资产/份额流转没有任何重入保护。
- `_inbound` 的顺序是 **交互在前、效果在后**（先 `safeTransferFrom` 外部调用，后 `share.mint`），与 CEI 相反；若 `asset` 合约不是标准 ERC20（可在 `initialize` 时配置），其 `transferFrom` 回调可重入 `deposit()` 造成份额超发。
- 已核查的重入面：**没有可利用路径**——
  - `oracle.latestRoundData()`/`nextPrice()` 均为 `view`，编译为 STATICCALL，无法改状态；
  - `asset`/`share` 在 `initialize` 时由 owner 一次性设定（`Teller.sol:159-160`），运行期只能通过 UUPS 升级更换（Teller.sol:702-710），升级权限与资产身份绑定在同一信任域；
  - `_outbound` 的顺序是 `share.burn` 先于资产转账（第 249 vs 252 行），符合 CEI。
- 因此列为低置信度的纵深防御问题，而非可利用漏洞。

修复建议：若资产/份额代币允许被替换（未来升级引入动态 token 地址），应在 `_inbound`/`_outbound` 中把铸/销毁移到转账之前，或引入 `ReentrancyGuard`。

---

### F-15 `Limit` 默认 0 = “用默认”，而默认 0 = “禁止一切申赎”，且无“无限”哨兵

- 严重度：**Info**
- 涉及文件与行号：`Teller.sol:83-86`、`:170`、`:397-419`、`:668-676`
- 置信度：**确定**

代码片段：

```solidity
83:    struct Limit {
84:        uint56 subscribe;
85:        uint56 redeem;
86:    }
...
170:        limit[address(0)] = Limit(config.subscribeLimit, config.redeemLimit);
...
402:    function subscriptionLimitRemaining(address account, uint256 date) public view virtual returns (uint256 assets) {
403:        if ((assets = limit[account].subscribe) == 0) assets = limit[address(0)].subscribe;
404:        uint256 current = subscription[account][date];
405:        if (current > assets) return 0; // if subscription limit was reduced during the day to less than current
406:        else return assets - current;
407:    }
```

为什么是问题：

- 费率用 `type(uint64).max` 表示“免收费”，**额度却没有对应的“无限”哨兵**：默认值 0 语义为“禁止一切申赎”（第 403 行取默认 0 → `remaining=0` → `remaining < assets` → `LimitExceeded`）。运营方若想表达“不限额度”只能填一个具体的大数（`uint56` 上限 ≈ 7.2e16，即 6 位精度下约 720 亿枚），缺乏明确语义。
- 另外 `Limit` 用 `uint56`，而 `FeeSchedule` 用 `uint64`（第 79-80 行），精度上限不一致，属轻度设计不对称。
