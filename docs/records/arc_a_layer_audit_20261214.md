# Arc A-layer read-only audit (R16)

Target: official Arc contract-address table (https://docs.arc.io/arc/references/contract-addresses.md),
parsed into 50 rows (mainnet 24 / testnet 26). Read-only probes: eth_call
(owner() / admin() / implementation() / paused() / symbol() / decimals() / totalSupply())
plus eth_getStorageAt on the EIP-1967 implementation slot.
No transaction was ever signed or sent.

## 1. Per-chain state snapshot

### mainnet (https://rpc.mainnet.arc.io, 24 rows)

| Contract | Address | owner | admin | implementation | EIP-1967 impl | paused |
| --- | --- | --- | --- | --- | --- | --- |
| USDC | `0x3600000000000000000000000000000000000000` | 0e8a97f4 | 4fc716e0 | c1ae3ca6 | **ZERO** | - |
| EURC | `0xbEf5f6d51CB62b58e6A8f77868681825C6fe21c1` | a745f371 | 97f8be97 | 3fe5cf3c | **ZERO** | - |
| USYC | `0x8a5D989Bbb96929F689B0200f435f53dA42bF490` | d4475c4b | - | - | - | 0aa5f948 |
| Entitlements | `0xb69ecb156Dc0028198028c501340d5367845ca72` | bac9bc17 | - | - | **ZERO** | 07c38324 |
| Teller | `0x51A8CE47dC08ba5CD19c7aa84EA6fD6664f60f9b` | 74c55485 | - | - | - | 4beab1e6 |
| cirBTC | `0x171A4217b86A807A64eB94757Db6849fb4bDbAA0` | - | 0c25acc2 | 3fe5cf3c | **ZERO** | - |
| WETH | `0x128cC466B61f542da60c70e3aA11c10e19B84EDB` | 18b29f94 | - | - | **ZERO** | - |
| TokenMessengerV2 | `0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d` | f6889386 | 47c751ca | 929a41b4 | - | 929a41b4 |
| TokenMessengerWithFees | `0x71f54F818671cD0D7ea140Da213e5C8b5C92a408` | c61f0182 | - | - | - | a600210f |
| MessageTransmitterV2 | `0x81D40F21F12A8F0E3252Bccb954D722d4c464B64` | edd74ed5 | 44861bee | b6712df0 | **ZERO** | b6712df0 |
| TokenMinterV2 | `0xfd78EE919681417d192449715b2594ab58f5D002` | d126b45d | - | - | **ZERO** | - |
| MessageV2 | `0xec546b6B005471ECf012e5aF77FBeC07e0FD8f78` | - | - | - | - | - |
| CrossChainTokenService | `0x431871229103b780868f8C6BB820cd16ECf942BC` | 7795545f | - | - | **ZERO** | 405848cd |
| GatewayWallet | `0x77777777Dcc4d5A8B6E418Fd04D8997ef11000eE` | 8d83d4e2 | - | - | **ZERO** | cc5857de |
| GatewayMinter | `0x2222222d7164433c4C09B0b0D809a9b52C04C205` | 056e01db | - | - | **ZERO** | 7346eb3b |
| FxEscrow | `0xe2E5F173576B513d994073CCbDaCBE027d43DFe6` | 8970c916 | - | - | **ZERO** | 010285c2 |
| Memo | `0x5294E9927c3306DcBaDb03fe70b92e01cCede505` | - | - | - | - | - |
| Multicall3From | `0x522fAf9A91c41c443c66765030741e4AaCe147D0` | - | - | - | - | - |
| IdentityRegistry | `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` | cd062603 | - | - | - | 5e399c02 |
| ReputationRegistry | `0x8004BAa17C55a88189AE136b182e5fdA19dE9b63` | cd062603 | - | - | - | - |
| ValidationRegistry | `0x8004Cc8439f36fd5F9F049D9fF86523Df6dAAB58` | cd062603 | - | - | - | 7c2d7f99 |
| CREATE2 Factory (Arachnid) | `0x4e59b44847b379578588920cA78FbF26c0B4956C` | - | - | - | - | - |
| Multicall3 | `0xcA11bde05977b3631167028862bE2a173976CA11` | - | - | - | - | - |
| Permit2 | `0x000000000022D473030F116dDEE9F6B43aC78BA3` | - | - | - | - | - |

### testnet (https://rpc.testnet.arc.io, 26 rows)

| Contract | Address | owner | admin | implementation | EIP-1967 impl | paused |
| --- | --- | --- | --- | --- | --- | --- |
| USDC | `0x3600000000000000000000000000000000000000` | 897f9a03 | 8064b40d | c1ae3ca6 | **ZERO** | - |
| EURC | `0x89B50855Aa3bE2F677cD6303Cec089B5F319D72a` | 8039be8b | 661a2d95 | 0311017c | - | - |
| USYC | `0xe9185F0c5F296Ed1797AaE4238D26CCaBEadb86C` | a8107f13 | - | - | - | 8890b879 |
| Entitlements | `0xcc205224862c7641930c87679e98999d23c26113` | - | - | - | **ZERO** | 6e86b136 |
| Teller | `0x9fdF14c5B14173D74C08Af27AebFf39240dC105A` | a8528b21 | - | - | - | cfe1adf6 |
| cirBTC | `0xf0C4a4CE82A5746AbAAd9425360Ab04fbBA432BF` | da540bd5 | 09e1d335 | 88edeb23 | **ZERO** | - |
| WETH | `0x2c4047028a72803939b6fb674D01bC059B5C4961` | 18b29f94 | - | - | **ZERO** | - |
| TokenMessengerV2 | `0x8FE6B999Dc680CcFDD5Bf7EB0974218be2542DAA` | - | eeb0a534 | d452bf6d | - | d452bf6d |
| TokenMessengerWithFees | `0x8745D906D67C346E5eb1aEEED38Eb87F34DF0C0A` | 13893ef1 | - | - | - | 0ccb8f6f |
| MessageTransmitterV2 | `0xE737e5cEBEEBa77EFE34D4aa090756590b1CE275` | 2ae540a5 | b78679d0 | 77a62466 | **ZERO** | 77a62466 |
| TokenMinterV2 | `0xb43db544E2c27092c107639Ad201b3dEfAbcF192` | 7e6d6cd8 | - | - | **ZERO** | - |
| MessageV2 | `0xbaC0179bB358A8936169a63408C8481D582390C4` | - | - | - | - | - |
| CrossChainTokenService | `0x63753E722bd2C2A5DF6EE19C5106662208B81077` | 8b2fab15 | - | - | **ZERO** | c1560b5f |
| GatewayWallet | `0x0077777d7EBA4688BDeF3E311b846F25870A19B9` | c4479a89 | - | - | **ZERO** | 05776e28 |
| GatewayMinter | `0x0022222ABE238Cc2C7Bb1f21003F0a260052475B` | b2c4b844 | - | - | **ZERO** | fd0b84bf |
| FxEscrow | `0xd68256f4D69C6BbEcB873D8588AE0Dc6B8E22E10` | c1d8de7d | - | - | **ZERO** | 72021958 |
| Memo | `0x5294E9927c3306DcBaDb03fe70b92e01cCede505` | - | - | - | - | - |
| Multicall3From | `0x522fAf9A91c41c443c66765030741e4AaCe147D0` | - | - | - | - | - |
| IdentityRegistry | `0x8004A818BFB912233c491871b3d84c89A494BD9e` | cd062603 | - | - | - | 5e399c02 |
| ReputationRegistry | `0x8004B663056A597Dffe9eCcC1965A193B7388713` | cd062603 | - | - | - | be31da34 |
| ValidationRegistry | `0x8004Cb1BF31DAf7788923b405b754f57acEB4272` | cd062603 | - | - | - | 7c2d7f99 |
| AgenticCommerce reference implementation | `0x0747EEf0706327138c69792bF28Cd525089e4583` | - | - | - | - | a5fd351a |
| CREATE2 Factory (Arachnid) | `0x4e59b44847b379578588920cA78FbF26c0B4956C` | - | - | - | - | - |
| Multicall3 | `0xcA11bde05977b3631167028862bE2a173976CA11` | - | - | - | - | - |
| Permit2 | `0x000000000022D473030F116dDEE9F6B43aC78BA3` | - | - | - | - | - |
| Blocklisted | `0x70997970C51812dc3A010C7d01b50e0d17dc79C8` | - | **ZERO** | - | - | - |

## 2. Cross-chain shared privilege surface

### 2.1 Addresses holding a privileged role on BOTH chains (3)

| Address | Roles |
| --- | --- |
| `0x173d00f7e8702d176628963fbd4e1bcc18b29f94` | mainnet:WETH:owner(), testnet:WETH:owner() |
| `0x547289319c3e6aedb179c0b8e8af0b5acd062603` | mainnet:IdentityRegistry:owner(), mainnet:ReputationRegistry:owner(), mainnet:ValidationRegistry:owner(), testnet:IdentityRegistry:owner(), testnet:ReputationRegistry:owner(), testnet:ValidationRegistry:owner() |
| `0xc6ad664ac6679f4ce74e10e91449c93ec1ae3ca6` | mainnet:USDC:implementation(), testnet:USDC:implementation() |

### 2.2 Implementation addresses deployed on BOTH chains (2)

- `0x7274e874ca62410a93bd8bf61c69d8045e399c02` -> mainnet:IdentityRegistry, testnet:IdentityRegistry
- `0xdb31f5d9167f8ebc8b30fbbf814c4d297c2d7f99` -> mainnet:ValidationRegistry, testnet:ValidationRegistry

## 3. Risk observations

- **testnet / Blocklisted** `0x70997970C51812dc3A010C7d01b50e0d17dc79C8`: admin() is the zero address

## 4. Method and reproducibility

- Adapter under test: src/vulnclaw/code/engines/onchain_adapter.py (OnchainVerifyAdapter).
- Transport: plain JSON-RPC over HTTPS (eth_call / eth_getStorageAt), no Foundry dependency,
  no transaction signing, no state mutation.
- Script: _runtime_cache/arc_onchain_live.py; raw readings: _runtime_cache/arc_onchain_live_r16.json.
- Guarded by tests/test_onchain_adapter.py (13 tests) and tests/test_tool_wiring_regressions.py.

