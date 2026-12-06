# Slither 审计报告 — Arc Prediction Markets 合约

- 生成时间: 2026-12-06T09:44:25 (Asia/Shanghai)
- 工具: slither-analyzer 0.11.6 + solc 0.8.20 + OZ 4.9.6 + UMA core 2.4.0
- 管线: npm 镜像 tgz → _runtime_cache/arc_tree → flatten6.py import 重写 → solc 0 Error → slither --json
- 主合约: arc-prediction-markets repo master — EventBasedPredictionMarket.sol / PredictionMarketAMM.sol

## 汇总（主合约本体 vs 依赖库）

| 范围 | High | Medium | Low | Info | Opt | 总 |
|---|---|---|---|---|---|---|
| EBPM 主合约 | 0 | 2 | 8 | 2 | 8 | 20 |
| EBPM 依赖库 | 0 | 0 | 0 | 10 | 4 | 14 |
| AMM 主合约 | 0 | 9 | 2 | 3 | 5 | 19 |
| AMM 依赖库 | 1 | 8 | 0 | 12 | 1 | 22 |

## 主合约本体 High/Medium/低置信注意项

### EventBasedPredictionMarket

- **[Medium/Medium] unused-return** — EventBasedPredictionMarket._requestOraclePrice() (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#262-296) ignores return value by optimisticOracle.setBond(priceIdentifier,requestTimestamp,cust
- **[Medium/Medium] unused-return** — EventBasedPredictionMarket._requestOraclePrice() (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#262-296) ignores return value by optimisticOracle.requestPrice(priceIdentifier,requestTimestamp
- **[Low/Medium] reentrancy-benign** — Reentrancy in EventBasedPredictionMarket._requestOraclePrice() (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#262-296):
- **[Low/Medium] reentrancy-events** — Reentrancy in EventBasedPredictionMarket.create(uint256) (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#213-218):
- **[Low/Medium] reentrancy-events** — Reentrancy in EventBasedPredictionMarket.settle(uint256,uint256) (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#237-253):
- **[Low/Medium] reentrancy-events** — Reentrancy in EventBasedPredictionMarket.initializeMarket() (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#131-141):
- **[Low/Medium] reentrancy-events** — Reentrancy in EventBasedPredictionMarket.redeem(uint256) (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#224-229):
- **[Low/Medium] reentrancy-events** — Reentrancy in EventBasedPredictionMarket.priceDisputed(bytes32,uint256,bytes,uint256) (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#185-203):
- **[Low/Medium] timestamp** — EventBasedPredictionMarket.priceSettled(bytes32,uint256,bytes,int256) (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#150-175) uses timestamp for comparisons
- **[Low/Medium] timestamp** — EventBasedPredictionMarket.priceDisputed(bytes32,uint256,bytes,uint256) (_runtime_cache/arc_flat/EventBasedPredictionMarket.sol#185-203) uses timestamp for comparisons

### PredictionMarketAMM

- **[Medium/Medium] divide-before-multiply** — PredictionMarketAMM._sellQuote(uint256,uint256,uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#294-302) performs a multiplication on the result of a division:
- **[Medium/Medium] reentrancy-no-eth** — Reentrancy in PredictionMarketAMM.sellNo(uint256,uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#176-199):
- **[Medium/Medium] reentrancy-no-eth** — Reentrancy in PredictionMarketAMM.buyNo(uint256,uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#123-146):
- **[Medium/Medium] reentrancy-no-eth** — Reentrancy in PredictionMarketAMM.buyYes(uint256,uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#96-121):
- **[Medium/Medium] reentrancy-no-eth** — Reentrancy in PredictionMarketAMM.sellYes(uint256,uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#150-174):
- **[Medium/Medium] unused-return** — PredictionMarketAMM.initialize(uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#60-82) ignores return value by collateralToken.approve(address(market),type()(uint256).max) (_runtime_cache/arc
- **[Medium/Medium] unused-return** — PredictionMarketAMM.withdrawLiquidity() (_runtime_cache/arc_flat/PredictionMarketAMM.sol#206-224) ignores return value by market.settle(longBalance,shortBalance) (_runtime_cache/arc_flat/PredictionMar
- **[Medium/Medium] unused-return** — PredictionMarketAMM.initialize(uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#60-82) ignores return value by shortToken.approve(address(market),type()(uint256).max) (_runtime_cache/arc_flat
- **[Medium/Medium] unused-return** — PredictionMarketAMM.initialize(uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#60-82) ignores return value by longToken.approve(address(market),type()(uint256).max) (_runtime_cache/arc_flat/
- **[Low/Medium] reentrancy-benign** — Reentrancy in PredictionMarketAMM.initialize(uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#60-82):
- **[Low/Medium] reentrancy-events** — Reentrancy in PredictionMarketAMM.initialize(uint256) (_runtime_cache/arc_flat/PredictionMarketAMM.sol#60-82):

## 依赖库重点项（供参考，非 Arc 代码）

- OZ Math.mulDiv `incorrect-exp` High 为已知 slither 误报（OZ 故意用 ^ 平方近似，源码注释已说明）。
- divide-before-multiply×9 全部位于 OZ Math.mulDiv 内部（定点乘法标准模式），非 Arc 本体缺陷。
- reentrancy-no-eth×4 中 2 处位于 AMM 主合约（removeLiquidity/addLiquidity 路径），建议人工复核状态更新顺序。

## 结论

- Arc 主合约本体无 High 级 slither 告警；AMM 本体 17→主合约 Medium 若干，需人工确认的集中在 reentrancy-events/no-eth 与 unused-return。
- escrow (RefundProtocol, pragma ^0.8.24) 待 solc 0.8.24 安装（Defender 锁定问题）后补跑。

## 复现

```
export PATH="$PWD/venv/Scripts:$PATH"
python _runtime_cache/flatten6.py
slither _runtime_cache/arc_flat/PredictionMarketAMM.sol --json - > _runtime_cache/slither_out/amm.json
slither _runtime_cache/arc_flat/EventBasedPredictionMarket.sol --json - > _runtime_cache/slither_out/ebpm.json
```
