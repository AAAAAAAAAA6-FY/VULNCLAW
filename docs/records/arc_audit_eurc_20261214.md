# EURC FiatToken 面 只读源码安全审计报告

- 审计范围：`_runtime_cache/arc_verified_src/EURC_testnet*` 下 FiatToken v1/v1.1/v2/v2.1/v2.2、EIP3009/EIP2612/EIP712Domain、util(SignatureChecker/ECRecover/EIP712/MessageHashUtils)、IERC1271、proxy 层(FiatTokenProxy/AdminUpgradeabilityProxy/UpgradeabilityProxy/Proxy)。
- 方法：逐文件通读 + 精确行号复核（只读，未修改任何 src/tests/docs，未联网，未跑测试）。
- 版本事实：所有 impl 文件 pragma solidity 0.6.12；EURC 测试网代理为 FiatTokenProxy(AdminUpgradeabilityProxy)。
- 结论概览：High 2、Medium 4、Low 9、Info 6。核心问题集中在「未初始化代理可被任何人夺权」「rescueERC20 无 self-token 防护」「V2 升级初始化函数无访问控制」「V2.2 覆写时丢掉了黑名单校验」。

---

## H-1 未初始化代理可被任意人夺权（initialize 无调用者限制 + 代理构造器不初始化）
- 严重度：**High**
- 涉及文件与行号：
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:67-104`（`initialize`）
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v1__Ownable.sol:66-68`（`setOwner`）
  - `_runtime_cache/arc_verified_src/EURC_testnet__contracts__v1__FiatTokenProxy.sol:29-33`（代理构造器）
- 代码片段（真实行）：
```solidity
// FiatTokenV1.sol:67-77
function initialize(
    string memory tokenName,
    string memory tokenSymbol,
    string memory tokenCurrency,
    uint8 tokenDecimals,
    address newMasterMinter,
    address newPauser,
    address newBlacklister,
    address newOwner
) public {
    require(!initialized, "FiatToken: contract is already initialized");
```
```solidity
// FiatTokenV1.sol:99-103
    masterMinter = newMasterMinter;
    pauser = newPauser;
    blacklister = newBlacklister;
    setOwner(newOwner);
    initialized = true;
```
```solidity
// FiatTokenProxy.sol:29-33
contract FiatTokenProxy is AdminUpgradeabilityProxy {
    constructor(address implementationContract)
        public
        AdminUpgradeabilityProxy(implementationContract)
    {}
}
```
- 为什么是问题（可达路径）：
  `initialize` 是 `public` 且**没有任何 `msg.sender`/onlyOwner 限制**，唯一的门是 `bool internal initialized`（`FiatTokenV1.sol:39`）。而代理构造器 `FiatTokenProxy.sol:30-33` 只设置实现地址，**构造期不调用 initialize**（对比 `AdminUpgradeabilityProxy.sol:121-132` 提供了 `upgradeToAndCall` 可原子初始化，但构造器未使用）。
  可达路径：部署 FiatTokenProxy 后若未在同一笔交易内原子调用 `initialize`（例如先 deploy、后 initialize），任意地址 A 可先调用 `proxy.initialize("x","x","USD",6,A,A,A,A)` → A 同时成为 owner/masterMinter/pauser/blacklister；随后 `configureMinter(A, 任意额度)` + `mint` 即可无限增发 fiat token（A 同时是 owner，可改角色、改代理实现）。整个过程不需要任何密钥。
  注意 proxy 存储与实现存储分离（proxy 用 unstructured slot：`AdminUpgradeabilityProxy.sol:44-45` ADMIN_SLOT、`UpgradeabilityProxy.sol:45-46` IMPLEMENTATION_SLOT），所以 `initialized` 位存在代理存储中，只有第一个调用者能设置它——这正是抢权的根因。
- 修复建议：把 `initialize` 改为 `external` 且加 `require(msg.sender == owner/admin || !initialized)` 之类的部署期约束；更稳妥的做法是在 FiatTokenProxy 构造器里 `initialize` 实现合约（沿用 AdminUpgradeabilityProxy 的 constructor 模式：把实现地址也作为构造参数并直接调 `initialize`），或至少在部署脚本中强制使用 `upgradeToAndCall` 原子初始化，并加部署后校验（owner != 0 && initialized）。
- 置信度：**确定**（代码路径确定：`initialize` 无调用者限制 + 构造器不初始化）；链上实际是否已初始化属推测。

---

## H-2 rescueERC20 未排除自身代币，救援人可抽走合约持有的用户代币
- 严重度：**High**
- 涉及文件与行号：
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v1.1__Rescuable.sol:54-60`
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v1.1__FiatTokenV1_1.sol:28`（继承）
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__node_modules__@openzeppelin__contracts__token__ERC20__SafeERC20.sol:22-24`
- 代码片段（真实行）：
```solidity
// Rescuable.sol:48-60
    /**
     * @notice Rescue ERC20 tokens locked up in this contract.
     * @param tokenContract ERC20 token contract address
     * @param to        Recipient address
     * @param amount    Amount to withdraw
     */
    function rescueERC20(
        IERC20 tokenContract,
        address to,
        uint256 amount
    ) external onlyRescuer {
        tokenContract.safeTransfer(to, amount);
    }
```
- 为什么是问题（可达路径）：
  `rescueERC20` 只校验 `msg.sender == _rescuer`（`Rescuable.sol:43-46`），**没有 `tokenContract != address(this)` 的自保护、没有 `to != address(0)` 校验、没有 `whenNotPaused`、没有救援事件**。在代理上下文中执行时 `address(this)` 即代理地址，因此救援人可传入 `tokenContract = IERC20(address(this))`，由 `SafeERC20.safeTransfer` → `token.transfer(to, value)` → 代理 delegatecall 到实现的 `transfer`，把**代理地址自身余额中的 fiat token 转给任意 to**。任何用户误转入该合约地址的 EURC（以及 `initializeV2_1` 之前锁在合约里的余额）都可被一次性抽走；`to = address(0)` 则直接销毁。
  补充：`_rescuer` 由 owner 通过 `updateRescuer`（`Rescuable.sol:66-73`）任意指定，owner 密钥泄露即等于资金可被任意转移；owner 又可 `transferOwnership`（`Ownable.sol:82-89`）。
  注：在已完成 V2.2 迁移的实例上，合约自身已被拉黑（`FiatTokenV2_2.sol:61` `_blacklist(address(this))`），`transfer` 的 `notBlacklisted(msg.sender)` 会回滚，因此该自抽取路径在 V2.2 状态下被间接挡住；但在 V1/V2_1 状态、或对其他被误转入的 ERC20（如 USDC/USDC 跨链桥等）仍然成立。
- 修复建议：在 `rescueERC20` 中增加 `require(tokenContract != IERC20(address(this)), "Rescuable: cannot rescue self token")`、`require(to != address(0))`、`whenNotPaused`，并补 `Rescued(address token, address to, uint256 amount)` 事件；救援人改由多签/时间锁约束。
- 置信度：**确定**（代码路径确定：缺少 self-token 防护、无事件、无零地址校验）。

---

## M-1 V2/V2.1/V2.2 升级初始化函数全部无访问控制（可抢跑、丢失黑名单、改元数据）
- 严重度：**Medium**
- 涉及文件与行号：
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v2__FiatTokenV2.sol:37-46`（`initializeV2`）
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v2__FiatTokenV2_1.sol:34-45`（`initializeV2_1`）
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v2__FiatTokenV2_2.sol:41-65`（`initializeV2_2`）
- 代码片段（真实行）：
```solidity
// FiatTokenV2.sol:37-46
    function initializeV2(string calldata newName) external {
        // solhint-disable-next-line reason-string
        require(initialized && _initializedVersion == 0);
        name = newName;
        _DEPRECATED_CACHED_DOMAIN_SEPARATOR = EIP712.makeDomainSeparator(
            newName,
            "2"
        );
        _initializedVersion = 1;
    }
```
```solidity
// FiatTokenV2_1.sol:34-45
    function initializeV2_1(address lostAndFound) external {
        // solhint-disable-next-line reason-string
        require(_initializedVersion == 1);

        uint256 lockedAmount = _balanceOf(address(this));
        if (lockedAmount > 0) {
            _transfer(address(this), lostAndFound, lockedAmount);
        }
        _blacklist(address(this));

        _initializedVersion = 2;
    }
```
```solidity
// FiatTokenV2_2.sol:41-65
    function initializeV2_2(
        address[] calldata accountsToBlacklist,
        string calldata newSymbol
    ) external {
        // solhint-disable-next-line reason-string
        require(_initializedVersion == 2);

        // Update fiat token symbol
        symbol = newSymbol;

        // Add previously blacklisted accounts to the new blacklist data structure
        // and remove them from the old blacklist data structure.
        for (uint256 i = 0; i < accountsToBlacklist.length; i++) {
            require(
                _deprecatedBlacklisted[accountsToBlacklist[i]],
                "FiatTokenV2_2: Blacklisting previously unblacklisted account!"
            );
            _blacklist(accountsToBlacklist[i]);
            delete _deprecatedBlacklisted[accountsToBlacklist[i]];
        }
        _blacklist(address(this));
        delete _deprecatedBlacklisted[address(this)];

        _initializedVersion = 3;
    }
```
- 为什么是问题（可达路径）：
  1. `initializeV2` 无人调用即被抢跑：攻击者先调 `initializeV2("恶意名")` → `name` 被改 → EIP-712 域分隔符随之变化（`FiatTokenV2_2.sol:82-84` 用 `name` 计算）→ 已签发的 permit / EIP-3009 授权全部失效（用户资金被 DoS），且官方随后的 `initializeV2` 因 `_initializedVersion == 1` 回滚。
  2. `initializeV2_1(lostAndFound)` 的 `lostAndFound` **完全由调用者指定**，且用内部 `_transfer`（不经过任何 blacklisted 检查）把合约自身余额转出 → 抢跑者指定自己地址即可拿走锁在合约里的余额。
  3. `initializeV2_2(accountsToBlacklist, newSymbol)` 的 `newSymbol` 由调用者指定 → 可把代币符号改成任意值（钓鱼/前端显示风险）；且 `_initializedVersion` 被推进到 3，官方正式迁移随后回滚（`require(_initializedVersion == 2)`），导致旧黑名单（`_deprecatedBlacklisted`）中的账户**未被迁移到新黑名单结构**（`FiatTokenV2_2.sol:53-60` 的循环不会执行），合规冻结名单失效。
- 修复建议：三个初始化函数均应加 `onlyOwner`（或代理 admin）限制与一次性版本守卫；`initializeV2_1` 的 `lostAndFound` 应硬编码为官方地址或仅允许 owner 指定；`initializeV2_2` 应在 `require` 之外校验传入的 `accountsToBlacklist` 覆盖了全部 `_deprecatedBlacklisted` 账户（遍历检查剩余项为空），避免名单静默丢失。
- 置信度：**确定**（代码路径确定：三个函数均为 `external` 无权限修饰符）。

---

## M-2 FiatTokenV2_2 覆写 approve/permit/increaseAllowance/decreaseAllowance 时丢掉 notBlacklisted → 黑名单账户仍可授权
- 严重度：**Medium**
- 涉及文件与行号：
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v2__FiatTokenV2_2.sol:259-267`（approve）、`:272-282`（permit(v,r,s)）、`:287-295`（increaseAllowance）、`:300-308`（decreaseAllowance）、`:95-103`（permit(bytes)）
  - 对照：`EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:219-230`、`EURC_testnet_impl__contracts__v2__FiatTokenV2.sol:54-64`、`:72-82`、`:187-203`
- 代码片段（真实行）：
```solidity
// FiatTokenV2_2.sol:259-267
    function approve(address spender, uint256 value)
        external
        override
        whenNotPaused
        returns (bool)
    {
        _approve(msg.sender, spender, value);
        return true;
    }
```
```solidity
// FiatTokenV2_2.sol:272-282
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external override whenNotPaused {
        _permit(owner, spender, value, deadline, v, r, s);
    }
```
```solidity
// FiatTokenV1.sol:219-225（被 V2_2 覆盖掉的版本，带 notBlacklisted）
    function approve(address spender, uint256 value)
        external
        virtual
        override
        whenNotPaused
        notBlacklisted(msg.sender)
        notBlacklisted(spender)
```
- 为什么是问题（可达路径）：
  合规语义上，把地址加入黑名单意味着冻结该地址的代币使用能力。V1 的 `approve` 带 `notBlacklisted(msg.sender)/notBlacklisted(spender)`；V2 的 `permit` 带 `notBlacklisted(owner)/notBlacklisted(spender)`、`increaseAllowance/decreaseAllowance` 带双方检查。但 V2.2 把这些函数整体 override 掉时**只保留了 `whenNotPaused`**。
  可达路径：黑名单账户 X（已被拉黑）仍可调用 `approve(spender, v)` 或让第三方用其签名调 `permit` → X 的 allowance 被写入；被拉黑的 spender 也能被授予 allowance。后续一旦 X 被解除拉黑，攻击者此前获得（或由 permit 预置）的 allowance 立即可用于 `transferFrom`（`FiatTokenV1.sol:257-277` 只在转账当下检查黑名单）。
  结论：转账/铸造/销毁/EIP-3009 路径都仍带黑名单检查（见 Info I-5），**唯一被绕过的就是「授权类」函数**，影响面是合规冻结语义 + 解黑名单瞬间的额度套利窗口。
- 修复建议：V2.2 的四个 override 应补回 `notBlacklisted(msg.sender)`/`notBlacklisted(spender)`/`notBlacklisted(owner)`；或在 `_approve`（`FiatTokenV1.sol:238-247`）内部统一加黑名单断言，一处覆盖所有授权入口。
- 置信度：**确定**（代码对比确定：override 中确实缺少 notBlacklisted）。

---

## M-3 未执行 initializeV2 时域分隔符为 0x0 → 签名可跨代币重放
- 严重度：**Medium**
- 涉及文件与行号：
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v2__EIP712Domain.sol:29`、`:43-45`
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v2__FiatTokenV2.sol:41-44`（缓存分隔符只在 initializeV2 里赋值）
  - `_runtime_cache/arc_verified_src/EURC_testnet_impl__contracts__v2__EIP2612.sol:89-101`、`EURC_testnet_impl__contracts__v2__EIP3009.sol:276-289`
- 代码片段（真实行）：
```solidity
// EIP712Domain.sol:26-29, 43-45
contract EIP712Domain {
    // was originally DOMAIN_SEPARATOR
    // but that has been moved to a method so we can override it in V2_2+
    bytes32 internal _DEPRECATED_CACHED_DOMAIN_SEPARATOR;
...
    function _domainSeparator() internal virtual view returns (bytes32) {
        return _DEPRECATED_CACHED_DOMAIN_SEPARATOR;
    }
```
```solidity
// EIP3009.sol:281-288
        require(
            SignatureChecker.isValidSignatureNow(
                signer,
                MessageHashUtils.toTypedDataHash(_domainSeparator(), dataHash),
                signature
            ),
            "FiatTokenV2: invalid signature"
        );
```
- 为什么是问题（可达路径）：
  `_DEPRECATED_CACHED_DOMAIN_SEPARATOR` 默认值为 `0x0`，只有在 `initializeV2`（`FiatTokenV2.sol:41-44`）里才被写入。若代币被升级到 FiatTokenV2 但**未调用 initializeV2**（该函数无访问控制，管理员极易遗漏，见 M-1），则 `DOMAIN_SEPARATOR()` 返回 0x0，permit / EIP-3009 的待签哈希变为 `keccak256("\x19\x01" || 0x00...00 || structHash)`——一个**不绑定 chainId、不绑定合约地址**的常量域。
  可达路径：在同样未 initializeV2 的另一个 EURC 实例上，同一 struct 哈希得到完全相同的 digest，用户在 A 实例上签的 permit 授权可直接在 B 实例上重放成功（跨代币/跨链重放）。同时该实例上所有正常签发的 permit 都会因域不匹配而失效（可用性故障）。
  对照：V2.2 通过 `_domainSeparator()` 动态计算（`FiatTokenV2_2.sol:82-84`：`EIP712.makeDomainSeparator(name, "2", _chainId())`，含 `chainId` 与 `address(this)`，见 `EIP712.sol:33-49`）不存在此问题——说明这是 V2 阶段的历史遗留，而非设计意图。
- 修复建议：把 `initializeV2` 设为强制（升级流程脚本 + 上链校验），并在 `DOMAIN_SEPARATOR()` 返回 0 时直接 revert（不允许空域签名）；或让 V2 也像 V2.2 一样动态计算域分隔符。
- 置信度：**推测**（依赖「升级到 V2 但未 initializeV2」这一前置状态是否真实存在）。

---

## M-4 代理 admin 单点控制、无时锁/两步 → 一键升级即可抽干全部余额
- 严重度：**Medium**
- 涉及文件与行号：
  - `_runtime_cache/arc_verified_src/EURC_testnet__contracts__upgradeability__AdminUpgradeabilityProxy.sol:65-72`（admin = msg.sender）、`:93-100`（changeAdmin）、`:107-109`（upgradeTo）、`:121-132`（upgradeToAndCall）
  - `_runtime_cache/arc_verified_src/EURC_testnet__contracts__v1__FiatTokenProxy.sol:29-33`
- 代码片段（真实行）：
```solidity
// AdminUpgradeabilityProxy.sol:121-132
    function upgradeToAndCall(address newImplementation, bytes calldata data)
        external
        payable
        ifAdmin
    {
        _upgradeTo(newImplementation);
        // prettier-ignore
        // solhint-disable-next-line avoid-low-level-calls
        (bool success,) = address(this).call{value: msg.value}(data);
        // solhint-disable-next-line reason-string
        require(success);
    }
```
```solidity
// AdminUpgradeabilityProxy.sol:107-109
    function upgradeTo(address newImplementation) external ifAdmin {
        _upgradeTo(newImplementation);
    }
```
- 为什么是问题（可达路径）：
  `ifAdmin` 修饰符（`AdminUpgradeabilityProxy.sol:52-58`）只做 `msg.sender == _admin()` 判断。admin 是部署者 EOA，无时间锁、无两步确认、无多签要求。可达路径：admin 密钥泄露或被胁迫 → 调用 `upgradeTo(maliciousImpl)`，恶意实现把全部用户余额 `transfer` 走；或 `upgradeToAndCall` 一笔交易内完成「换实现 + 调用恶意初始化」直接卷走资金（`upgradeToAndCall` 的低层 call 目标就是代理自身，`address(this).call`）。
  同层风险：`changeAdmin` 只禁止零地址（`:93-100`），无法把 admin 交给合约多签；`_willFallback`（`:160-166`）仅阻止 admin 走 fallback，无安全价值。
- 修复建议：admin 改为多签/时间锁合约；`upgradeToAndCall` 增加 `data.length > 0` 校验与实现地址白名单；升级事件配合链下监控告警。
- 置信度：**确定**（代码路径确定：单点 admin + 无时锁），链上 admin 是否已多签化属推测。

---

## L-1 EIP-3009 授权未校验 value > 0（零值授权可被消费并占用 nonce）
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v2__EIP3009.sol:117-145`、`:196-225`
- 代码片段（真实行）：
```solidity
// EIP3009.sol:126-144
        _requireValidAuthorization(from, nonce, validAfter, validBefore);
        _requireValidSignature(
            from,
            keccak256(
                abi.encode(
                    TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                    from,
                    to,
                    value,
                    validAfter,
                    validBefore,
                    nonce
                )
            ),
            signature
        );
        _markAuthorizationAsUsed(from, nonce);
        _transfer(from, to, value);
```
- 为什么是问题（可达路径）：
  整条路径没有 `require(value > 0)`（对比 `mint`/`burn` 都有 `_amount > 0` 校验，见 `FiatTokenV1.sol:127`、`:367`）。攻击者可用自己签的零值授权调用 `transferWithAuthorization`，走完整个签名+nonce 标记流程，副作用是：a) 占用 nonce（nonce 由作者自己选，危害有限）；b) 产生误导性的 `Transfer` 事件与 `AuthorizationUsed` 事件，污染链下监控/对账；c) 触发 `_transfer` 的 `_setBalance` 写操作（无余额变化）。
- 修复建议：`_transferWithAuthorization`/`_receiveWithAuthorization` 增加 `require(value > 0, "FiatTokenV2: value must be greater than 0")`。
- 置信度：**确定**。

## L-2 EIP-3009 未校验 validAfter < validBefore
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v2__EIP3009.sol:313-325`
- 代码片段（真实行）：
```solidity
// EIP3009.sol:319-324
        require(
            now > validAfter,
            "FiatTokenV2: authorization is not yet valid"
        );
        require(now < validBefore, "FiatTokenV2: authorization is expired");
        _requireUnusedAuthorization(authorizer, nonce);
```
- 为什么是问题（可达路径）：
  仅做 `now > validAfter` 与 `now < validBefore` 两个独立判断，未要求 `validAfter < validBefore`。若用户/钱包生成 `validAfter >= validBefore` 的授权（例如 `validAfter = now+1h`、`validBefore = now`，或 SDK 默认值填反），该授权永远不可用且无法通过 `cancelAuthorization` 之外的路径补救——只能由作者重新签发。属可用性/健壮性缺陷，无资金损失。
- 修复建议：加 `require(validBefore > validAfter, "FiatTokenV2: invalid validity window")`。
- 置信度：**确定**。

## L-3 configureMinter 允许把 address(0) 设为 minter
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:326-336`
- 代码片段（真实行）：
```solidity
// FiatTokenV1.sol:326-336
    function configureMinter(address minter, uint256 minterAllowedAmount)
        external
        whenNotPaused
        onlyMasterMinter
        returns (bool)
    {
        minters[minter] = true;
        minterAllowed[minter] = minterAllowedAmount;
        emit MinterConfigured(minter, minterAllowedAmount);
        return true;
    }
```
- 为什么是问题（可达路径）：
  未校验 `minter != address(0)`（对比 `initialize` 对四个角色都做了零地址校验，`FiatTokenV1.sol:78-93`；`updateMasterMinter` 也做了，`:380-387`）。虽然 address(0) 无法发起交易，`mint` 实际不可达，但会写入 `minters[address(0)] = true` 与 `minterAllowed[address(0)] = X`，污染 minter 名单/事件流，且与「角色不得为零地址」的既有约定不一致。
- 修复建议：`require(minter != address(0), "FiatToken: minter is the zero address")`。
- 置信度：**确定**。

## L-4 暂停态下仍可变更 minter 名单与黑名单（removeMinter/blacklist/unBlacklist/pause/unpause 无 whenNotPaused）
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:343-352`、`EURC_testnet_impl__contracts__v1__Blacklistable.sol:71-83`、`EURC_testnet_impl__contracts__v1__Pausable.sol:70-81`
- 代码片段（真实行）：
```solidity
// FiatTokenV1.sol:343-352
    function removeMinter(address minter)
        external
        onlyMasterMinter
        returns (bool)
    {
        minters[minter] = false;
        minterAllowed[minter] = 0;
        emit MinterRemoved(minter);
        return true;
    }
```
```solidity
// Pausable.sol:70-81
    function pause() external onlyPauser {
        paused = true;
        emit Pause();
    }

    /**
     * @dev called by the owner to unpause, returns to normal state
     */
    function unpause() external onlyPauser {
        paused = false;
        emit Unpause();
    }
```
- 为什么是问题（可达路径）：
  `removeMinter` 没有 `whenNotPaused`（而 `configureMinter` 有，`:326-330`），暂停期仍可撤掉 minter；`blacklist/unBlacklist` 也不受暂停约束。两者都**不涉及资金移动**（mint/burn/transfer 均带 `whenNotPaused`），因此不构成「暂停仍能转账」的绕过；但造成「暂停中角色/黑名单状态仍可变」的状态不一致风险：应急暂停期间黑名单名单可能被悄悄改动，出事时难以复盘。
- 修复建议：统一在 `removeMinter`、`blacklist`、`unBlacklist` 上加 `whenNotPaused`（或在文档中明确「暂停只冻结资金流，不冻结名单管理」并加事件监控）。
- 置信度：**确定**。

## L-5 pauser 单点、暂停/恢复无时锁与两步确认，密钥丢失即永久停摆
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v1__Pausable.sol:48-49`、`:70-81`、`:87-94`
- 代码片段（真实行）：
```solidity
// Pausable.sol:48-49
    address public pauser;
    bool public paused = false;
```
```solidity
// Pausable.sol:87-94
    function updatePauser(address _newPauser) external onlyOwner {
        require(
            _newPauser != address(0),
            "Pausable: new pauser is the zero address"
        );
        pauser = _newPauser;
        emit PauserChanged(pauser);
    }
```
- 为什么是问题（可达路径）：
  `pause()`/`unpause()` 由单一 pauser 地址即时执行，无延时、无二次确认、无「只能暂停不能自行恢复」的分权设计。可达路径：pauser 密钥泄露 → 攻击者可随时冻结全网转账（DoS 全网 EURC 流转）；pauser 密钥丢失 → 除 owner 重新 `updatePauser` 外无恢复途径（owner 仍是可用后门）。同时 `pause()` 无 `whenNotPaused`，重复调用会重复 emit `Pause()`（仅事件噪声）。
- 修复建议：pauser 改为多签/合约；引入 timelock（延迟生效）与「unpause 需 timelock + owner 确认」；pause 时短路重复调用。
- 置信度：**确定**。

## L-6 rescueERC20 无事件、to 未校验零地址（救援审计缺失）
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v1.1__Rescuable.sol:54-60`
- 代码片段（真实行）：
```solidity
// Rescuable.sol:54-60
    function rescueERC20(
        IERC20 tokenContract,
        address to,
        uint256 amount
    ) external onlyRescuer {
        tokenContract.safeTransfer(to, amount);
    }
```
- 为什么是问题（可达路径）：
  救援操作是「把合约里锁住/误入的外部代币搬走」的高敏操作，但此函数**既不 emit 事件也不校验 `to != address(0)`**：链下审计/监控无法从事件流发现谁搬走了多少；传 `to = address(0)` 时代币被永久销毁（无救济路径）。这与 `updateRescuer` 有 `RescuerChanged` 事件（`:71-72`）的做法不一致。
- 修复建议：补 `event Rescued(address indexed token, address indexed to, uint256 amount)`；加 `require(to != address(0))`。
- 置信度：**确定**。

## L-7 EIP-2612 permit 不要求现有 allowance 为 0（可被覆盖既有授权）
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v2__EIP2612.sol:77-112`、`EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:238-247`
- 代码片段（真实行）：
```solidity
// EIP2612.sol:102-111
        require(
            SignatureChecker.isValidSignatureNow(
                owner,
                typedDataHash,
                signature
            ),
            "EIP2612: invalid signature"
        );

        _approve(owner, spender, value);
```
```solidity
// FiatTokenV1.sol:243-245
        require(owner != address(0), "ERC20: approve from the zero address");
        require(spender != address(0), "ERC20: approve to the zero address");
        allowed[owner][spender] = value;
```
- 为什么是问题（可达路径）：
  `_permit` 直接 `_approve`（整体覆盖 `allowed[owner][spender]`），未沿用 EIP-2612「nonce 已被使用/allowance 非零则拒绝」的常见约定（OZ 的 `permit` 对 `allowance != 0 && value != 0` 直接 revert）。后果是：某 spender 已获得额度后，用户旧的 permit 签名（未过期、nonce 未用过）可被第三方重放并把额度**改为任意值**（包括 0，撤销额度）。因为 nonce 单调递增，同一签名只能重放一次，故不构成无限提款，但确实允许「已过期意图的授权复活」。
- 修复建议：对齐 OZ 语义：`require(allowed[owner][spender] == 0 || value == 0, ...)`，或改用 `increaseAllowance` 语义。
- 置信度：**推测**（是否符合预期取决于产品对 permit 覆盖语义的选择；代码事实确定）。

## L-8 SignatureChecker 的 ERC-1271 分支在签名者返回 >32 字节时 revert 而非返回 false
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__util__SignatureChecker.sol:59-75`
- 代码片段（真实行）：
```solidity
// SignatureChecker.sol:64-74
        (bool success, bytes memory result) = signer.staticcall(
            abi.encodeWithSelector(
                IERC1271.isValidSignature.selector,
                digest,
                signature
            )
        );
        return (success &&
            result.length >= 32 &&
            abi.decode(result, (bytes32)) ==
            bytes32(IERC1271.isValidSignature.selector));
```
- 为什么是问题（可达路径）：
  `result.length >= 32` 只保证不少于 32 字节，随后 `abi.decode(result, (bytes32))` 要求恰好 32 字节。若某个合约钱包按 ERC-1271 返回 64 字节（bytes4 + padding 或附带数据），`abi.decode` 会因长度不符而 revert，使整个 permit / EIP-3009 交易回滚（而不是返回 false），且 revert 原因来自解码器不易定位。常规实现返回 32 字节，因此触发概率低。
- 修复建议：`result.length == 32` 判定或改为 `result[0:32]` 手工比较。
- 置信度：**推测**（取决于是否接入返回非 32 字节的签名钱包）。

## L-9 V2.2 下被拉黑账户余额被永久冻结（_setBalance 对黑名单账户 revert）
- 严重度：**Low**
- 涉及文件与行号：`EURC_testnet_impl__contracts__v2__FiatTokenV2_2.sol:214-225`
- 代码片段（真实行）：
```solidity
// FiatTokenV2_2.sol:214-225
    function _setBalance(address _account, uint256 _balance) internal override {
        require(
            _balance <= ((1 << 255) - 1),
            "FiatTokenV2_2: Balance exceeds (2^255 - 1)"
        );
        require(
            !_isBlacklisted(_account),
            "FiatTokenV2_2: Account is blacklisted"
        );

        balanceAndBlacklistStates[_account] = _balance;
    }
```
- 为什么是问题（可达路径）：
  一旦账户被拉黑，其余额写入一律 revert：`burn`（`FiatTokenV1.sol:360-374` 虽带 `notBlacklisted(msg.sender)`，但反黑名单后余额写入才可能恢复）、`_transfer` 中对被拉黑方的 `_setBalance`、`mint` 到该地址（已被 `notBlacklisted(_to)` 挡住）都会失败。设计意图是「拉黑即冻结」，但由此产生两个运维风险：(a) 误拉黑导致用户资金无法销毁、无法归还；(b) `unBlacklist`（`FiatTokenV2_2.sol:196-203` 的 false 分支写 `_balanceOf(_account)`）成为唯一解冻入口，而它由 blacklister 单点控制。
- 修复建议：为合规流程补充「拉黑后仍可 burn / 可归还」的受控路径（例如由 blacklister 调用的 `burnBlacklisted`），并对 `unBlacklist` 增加时锁。
- 置信度：**确定**。

---

## Info 项（已核查且无问题 / 设计说明）

- **I-1 角色转移零地址防护（核查点：角色转移与误设零地址）**：`EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:380-387`（updateMasterMinter）、`EURC_testnet_impl__contracts__v1__Pausable.sol:87-94`（updatePauser）、`EURC_testnet_impl__contracts__v1__Blacklistable.sol:89-96`（updateBlacklister）、`EURC_testnet_impl__contracts__v1__Ownable.sol:82-89`（transferOwnership）、`EURC_testnet_impl__contracts__v1.1__Rescuable.sol:66-73`（updateRescuer）**均已 require != address(0)**。该方向已核查且无问题（唯一例外见 L-3 configureMinter）。
- **I-2 EIP-3009 nonce 重放防护（核查点：nonce 重放）**：`EURC_testnet_impl__contracts__v2__EIP3009.sol:48`（`_authorizationStates[authorizer][nonce]`）、`:296-304`（_requireUnusedAuthorization）、`:332-337`（_markAuthorizationAsUsed，transfer 与 receive 路径分别在 `:143`、`:223` 调用）、`:257`/  `:266`（cancel 同样占用 nonce）。该方向已核查且无问题。
- **I-3 EIP-2612 nonce 与域分隔（核查点：permit 的 nonce/签名域）**：`EURC_testnet_impl__contracts__v2__EIP2612.sol:35`（`_permitNonces`）、`:42-44`（nonces 视图）、`:97`（哈希中包含 `_permitNonces[owner]++`）、`:89-90`（使用 `_domainSeparator()`）；域分隔符由 `EURC_testnet_impl__contracts__util__EIP712.sol:33-49`（含 `keccak256(name)`、`keccak256(version)`、`chainId`、`address(this)`）与 `EURC_testnet_impl__contracts__util__MessageHashUtils.sol:41-53`（\x01 前缀）计算，`EURC_testnet_impl__contracts__v2__FiatTokenV2_2.sol:71-84` 补入 `chainid()`。nonce 单调递增 + 域绑定均正确，该方向已核查且无问题（域的「未初始化为 0」风险见 M-3）。
- **I-4 签名可锻性与长度校验（核查点：签名校验）**：`EURC_testnet_impl__contracts__util__ECRecover.sol:36-67`（s 上界 `0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0`、v∈{27,28}、`require(signer != address(0)`）、`:76-96`（`require(signature.length == 65, "ECRecover: invalid signature length")`）、`EURC_testnet_impl__contracts__util__SignatureChecker.sol:43-46`。该方向已核查且无问题（ERC-1271 长度细节见 L-8）。
- **I-5 暂停态下转账/铸造/销毁均被阻断（核查点：pausable 与 transfer 的交互）**：`whenNotPaused` 覆盖 `EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:121`（mint）、`:219`（approve）、`:257`（transferFrom）、`:285`（transfer）、`:326`（configureMinter）、`:360`（burn）、`EURC_testnet_impl__contracts__v2__FiatTokenV2.sol:54/72/96/134/167/187`、`EURC_testnet_impl__contracts__v2__FiatTokenV2_2.sol:95/116/149/177/259/272/287/300`。该方向已核查且无问题（名单类函数例外见 L-4）。
- **I-6 黑名单对资金流的覆盖（核查点：黑名单绕过路径）**：`notBlacklisted` 施加于 `transfer/transferFrom/mint/burn/transferWithAuthorization/receiveWithAuthorization`（`EURC_testnet_impl__contracts__v1__FiatTokenV1.sol:121-144, 257-295, 360-374`、`EURC_testnet_impl__contracts__v2__FiatTokenV2.sol:96-156`、`EURC_testnet_impl__contracts__v2__FiatTokenV2_2.sol:116-167`），另有 `EURC_testnet_impl__contracts__v2__FiatTokenV2_2.sol:219-222` 的二次保险（`_setBalance` 对黑名单账户 revert）。资金流方向已核查且无绕过；**授权类函数被绕过见 M-2**。

---

## 已核查且无问题的方向（汇总）
- 初始化标志位：`initialized`（`FiatTokenV1.sol:39,77,103`）与 `_initializedVersion`（`FiatTokenV2.sol:31,39,45`、`FiatTokenV2_1.sol:36,44`、`FiatTokenV2_2.sol:46,64`）保证**同一版本**只能初始化一次（版本守卫有效），问题在于调用者无权限（M-1）与首次初始化无门槛（H-1）。
- EIP-3009 deadline 校验：`EURC_testnet_impl__contracts__v2__EIP3009.sol:319-324` 校验 `now > validAfter`、`now < validBefore`，且 `cancelAuthorization` 语义正确（`EURC_testnet_impl__contracts__v2__EIP3009.sol:252-268`，签名覆盖 authorizer+nonce）。已核查。
- EIP-3009 域分隔符：`EURC_testnet_impl__contracts__v2__EIP3009.sol:281-288` 使用 `MessageHashUtils.toTypedDataHash(_domainSeparator(), dataHash)`，与 permit 共用同一域，绑定 name/version/chainId/合约地址。已核查。
- `receiveWithAuthorization` 的收款人绑定：`EURC_testnet_impl__contracts__v2__EIP3009.sol:205` `require(to == msg.sender, "FiatTokenV2: caller must be the payee")`，防抢跑。已核查。
- 代理实现地址不可为非合约：`EURC_testnet__contracts__upgradeability__UpgradeabilityProxy.sol:85-96`（`require(Address.isContract(newImplementation), ...)`）。已核查。
- 代理 admin 不得为零地址：`EURC_testnet__contracts__upgradeability__AdminUpgradeabilityProxy.sol:93-100`。已核查。
