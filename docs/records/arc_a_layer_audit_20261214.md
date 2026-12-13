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


## 5. Source-verified scope (Sourcify) and the three scope reports

Source acquisition: Sourcify v2 API `https://sourcify.dev/server/v2/contract/{chainId}/{addr}?fields=all`;
the chains endpoint lists Arc Mainnet (chainId 5042) and Arc Testnet (chainId 5042002) as supported.
Only two contracts on the whole Arc table are source-verified:

| Chain | Contract | Proxy | Verified implementation | Compiler | Match |
| --- | --- | --- | --- | --- | --- |
| mainnet 5042 | USYC `0x8a5D989Bbb96929F689B0200f435f53dA42bF490` | EIP-1967 proxy | `0x7Eb324c2B505fc778fa3480a587ebDa70aa5f948` (YieldCoin) | 0.8.21 / impl 0.8.26 | runtimeMatch=match |
| testnet 5042002 | EURC `0x89B50855Aa3bE2F677cD6303Cec089B5F319D72a` | ZeppelinOS proxy | `0xECA045ED98a6D70887d2050F3BE1Fb0F0311017c` (FiatTokenV2_2) | 0.6.12 | exact_match |

Everything else on the official address table returned 404 (USDC native, mainnet EURC, USYC testnet,
Entitlements and Teller proxies and implementations, Oracle, ERC-8004 registries).

Three scope reports were produced and are stored next to this document:

- `docs/records/arc_audit_usyc_access_20261214.md` (542 lines) - USYC access-control surface
  (YieldCoin, Ownable, RolesAuthority, Access): Medium 7 (6 confirmed + 1 inferred), Low 5, plus Info.
- `docs/records/arc_audit_teller_20261214.md` (569 lines) - Teller accounting surface
  (F-01..F-18): High 2, Medium 6, Low 6, Info 4, plus 9 explicitly cleared items and a BigInt recomputation appendix.
- `docs/records/arc_audit_eurc_20261214.md` (531 lines) - EURC FiatToken family: High 2, Medium 4, Low 9, Info 6.

## 6. Deployed bytecode vs reviewed source - a generation gap exists

The deployed Teller implementation is **not** the revision captured by Sourcify:

- Teller implementation runtime code = 23,148 bytes (46,296 hex chars); dispatcher = 60 selectors.
- A corrected Solidity signature parser over the 39 verified USYC mainnet source files yields 205 signatures
  (uint64/uint56 normalised to uint256, public-variable getters generated, public-mapping getters resolved).
- Diff against the deployed dispatcher: **matched 47 / deployed-only 13 / source-only 158**.
- The 13 deployed-only selectors, named via the 4byte directory:
  `asset()` 0x38d52e0f, `share()` 0xa8d5fd65, `oracle()` 0x7dc0d1d0, `authority()` 0xbf7e214f,
  `feeManager()` 0xd0fb0203, `setFeeManager(address)` 0x472d35b9,
  `subscription(address,uint256)` 0x44d14ff4, `redemption(address,uint256)` 0x616bcd21,
  `depositWithPermit(uint256,address,uint256,uint8,bytes32,bytes32)` 0x50921b23.
- Four deployed selectors remain unnamed even after a 1,920-signature brute force and a 4byte lookup:
  0x037549cf, 0x214ea248, 0xd48532b3, 0xfad3985b.
- Grep over the reviewed source for feeManager / setFeeManager / feeVault / feeRouter / feeCollector /
  feeController / feeConfig returns **zero** hits, and the reviewed Teller holds only three mappings
  (`feeSchedule`, `_treasury`, `limit`).

Conclusion: the deployed Teller is a **newer build** that moved fee configuration into an external
fee-routing contract and added a per-account subscription/redemption interface. The source-level
accounting findings (F-01..F-18) therefore describe the reviewed revision, not the deployed one;
the fee-routing delta is observable on-chain only and is **not covered by any source finding**.

## 7. On-chain behavioural evidence (read-only)

### 7.1 Clone topology

USYC, Entitlements, Teller and Oracle are **EIP-1167 minimal-proxy clones** (183-byte proxy stub whose
runtime code is byte-identical apart from the metadata hash). The proxy stub has no dispatcher of its
own, so every selector is served by the implementation. An earlier hypothesis that the deployed ABI
differed from the source was wrong: the dispatcher matches the source function set almost exactly.

### 7.2 Shared authority root

- `USYC.authority()` = `Teller.authority()` = `FeeManager.authority()` = `0xb69ecb156Dc0028198028c501340d5367845ca72`
  (Entitlements proxy). One permission root governs the token, the teller and the fee router.
- `Entitlements.owner()` = `0x46a3b46d806c632e4c7b3e7fe4d677dabac9bc17`; `USYC.owner()` = `0x6a010e562eb99f2aea4a98e8d3d33556d4475c4b`;
  `Teller.owner()` = `0x0fc8d5671fd0778494600871c7f3dd8b74c55485`; all three have `pendingOwner() = 0`.
  The owner key and the authority key are separate keys (see the Medium inference in the USYC scope report).

### 7.3 Minter allowance - the source finding confirmed on-chain

- `USYC.minterAllowance(Teller proxy)` = `type(uint256).max` (uncapped).
- `USYC.minterAllowance(USYC owner)` = 0, `minterAllowance(Teller owner)` = 0.
- An `eth_call` of `mint(address,uint256)` sent with msg.sender = the Teller proxy **succeeds**; the same
  call from the USYC owner, the authority owner, the teller owner or the implementation reverts with
  `panic 0x11` (arithmetic underflow on `minterAllowance[msg.sender] - amount`).
- => the Teller is the only authorised minter of USYC and its allowance never decays, which is exactly
  the Medium finding of the USYC scope report, now proven against live state.

### 7.4 Role bits versus capability table

- `getUserRoles(Teller proxy)` = `0x200` (bit 9 = ROLE_TELLER); role 9 confirmed via `doesUserHaveRole`.
- Every probed owner address (Entitlements owner, USYC owner, Teller owner) returns role bits `0`.
- `canCall(...)` on the deployed Entitlements reverts with **empty** return data for all 27 probed
  (sender, target, selector) combinations, and it is not one of the known custom errors
  (`NotPermissioned()` = 0x7f63bd0f, `NoAccess()` = 0x2c1a75e2). Write entrances surface only as
  `NotPermissioned`. => the permission decision lives in a capability table that cannot be enumerated
  from outside; the effective authorisation of a key is not publicly derivable.

### 7.5 Fee routing delegation (deployed-only surface)

| Read | Teller proxy | FeeManager `0x5f7fc0d52774dcefbf6a6a862b0a6de3abcac9bb` |
| --- | --- | --- |
| `feeManager()` | 0x5f7fc0d52774dcefbf6a6a862b0a6de3abcac9bb | - |
| `subscriptionFeeRate(address)` | 40000000000000000 (**4%**) | 40000000000000000 (**4%**) |
| `redemptionFeeRate(address)` | 30000000000000000 (**3%**) | 30000000000000000 (**3%**) |
| `feeSchedule(address)` | revert | returns both rates |
| `feeRecipient()` | 0xdc2ff6e3b8afd22e360b2cd641ad705de61a8ac1 | revert |
| `authority()` | 0xb69ecb156dc0028198028c501340d5367845ca72 | 0xb69ecb156dc0028198028c501340d5367845ca72 |

- FeeManager is a **non-proxy** contract (5,432 bytes, 11 selectors: `feeSchedule(address)`,
  `subscriptionFeeRate(address)`, `redemptionFeeRate(address)`, `setFees(address,uint64,uint64)`,
  `authority()` plus five unnamed).
- `setFees(address,uint64,uint64)` on FeeManager and `setFeeManager(address)` / `setFeeRecipient(address)` /
  `setOracle(address)` / `setTreasury(address,address)` / `setAfterHourTrading(uint256)` on the Teller all
  revert `NotPermissioned (0x7f63bd0f)` for the Teller owner, the Entitlements owner and a random sender.
  Every write path is gated; none of them is reachable by the known owner keys.
- Teller proxy storage layout (read via eth_getStorageAt): slot 50 = owner (packed with a flag),
  slot 100 = asset (USDC), slot 101 = share (USYC), slot 102 = oracle, slot 103 = oracle scale 1e18,
  slot 104 = feeRecipient, slot 106 = afterHourTrading 0x578 (14:00 ET), slot 112 = the feeManager
  pointer. The fee manager is therefore a **mutable storage field** of the deployed build, not a value
  fixed by the reviewed source, and it is switchable by a capability-table holder.

### 7.6 Other live readings

- Teller: `totalAssets()` = 187,055, `mintPrice()` = 1,147,085,960,349,290,000 (1.147 USDC per share),
  `limit(address(0))` = two `type(uint256).max` words (unlimited), `treasury(address(0))` =
  `0x74c053214b945126649e1fc45833d01e61f55aae`.
- Oracle `0x4bc8d5acd3d040d2903dd9c5b7048520c6ff537a` is a clone of `0x88bd154df6ab08f71443e845841727162d88f65b`.
- Teller reference `0x41ecf227a4ce2564e8fd1a01082cb56bb8e1344f` (1,620 bytes, no dispatcher, every probe
  returns empty data) is embedded in the Teller implementation but cannot be named or read.
- EURC testnet is live and initialised (owner `0x7a154ea9156d354504ad9a401380aa548039be8b`, admin
  `0x667b894bcc6899f5df1eba73c006b94c661a2d95`, implementation `0xeca045ed98a6d70887d2050f3be1fb0f0311017c`),
  so the EURC High finding about an uninitialised proxy does not describe the current deployment - it
  describes the reviewed proxy pattern, which remains live in any redeploy of the same contracts.

## 8. Consolidated verdict

Source-level (three scope reports, 2 verified contracts only): **High 4, Medium 17, Low 20, Info 10**,
of which the deployed-generation delta invalidates nothing outright but re-scopes the Teller findings:
the deployed Teller is a newer build whose fee configuration moved to an external FeeManager contract
and whose subscription/redemption accounting is a per-account interface absent from the reviewed source.

Chain-confirmed facts that harden source findings:

- USYC minter allowance for the Teller proxy = `type(uint256).max` and never decays; the Teller is the
  only authorised minter (USYC scope report Medium 1).
- Every rate/limit write entrance reverts `NotPermissioned (0x7f63bd0f)` for all known owner keys;
  authorisation lives in a non-enumerable capability table inside the shared Entitlements authority
  `0xb69ecb156Dc0028198028c501340d5367845ca72`.
- The feeManager pointer is mutable storage (Teller proxy slot 112) switchable by a capability-table
  holder - a privilege axis that exists only in the deployed build.

Most severe items worth escalation to the program scope owner:

1. Teller oracle price path (F-01, source-verified): a non-positive or stale oracle price lets a
   withdrawer exchange one share for the full asset balance; no staleness check exists.
2. Default-fee sentinel (F-02, source-verified): `type(uint64).max` is treated as an unset marker in
   one code path and as a real rate in another, producing an effective 15.57% fee.
3. EURC proxy-init race (H-1, source-verified pattern): `initialize` is public with a boolean guard
   and the proxy constructor does not initialise; any redeploy of this pattern reopens the takeover.
4. Deployed-only fee routing: the fee-manager delegation and the unnamed selectors 0x037549cf /
   0x214ea248 / 0xd48532b3 / 0xfad3985b have **no reviewed source**, so they are unauditable from
   source and can only be bounded by behavioural probes.

## 9. Reproducibility

- Probes (read-only eth_call / eth_getStorageAt / eth_getCode, no signing): `_runtime_cache/arc_probe4.py`
  through `_runtime_cache/arc_probe31.py`; raw dispatcher and diff tables in `_runtime_cache/arc_probe11.json`.
- Source fetch: `_runtime_cache/arc_src_fetch.py` / `arc_impl_fetch.py`; verified sources cached under
  `_runtime_cache/arc_verified_src/`.
- Adapter under test: src/vulnclaw/code/engines/onchain_adapter.py (OnchainVerifyAdapter, JSON-RPC,
  guarded by tests/test_onchain_adapter.py, 13 tests).
- Scope reports (source-level): docs/records/arc_audit_usyc_access_20261214.md,
  docs/records/arc_audit_teller_20261214.md, docs/records/arc_audit_eurc_20261214.md.

