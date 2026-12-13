# Arc（Circle）USYC 已验证合约源码 — 范围 A：权限与可升级面 安全审计报告

- TAG: usyc_access
- 审计对象: _runtime_cache/arc_verified_src/ 下 USYC mainnet（proxy 层 + impl 层）已验证源码
- 审计方式: 只读源码级审计（仅读取 _runtime_cache/arc_verified_src/，未修改任何 src/ tests/ docs/ 文件，未执行 git / 网络请求 / pytest）
- 审计范围: YieldCoin.sol、Ownable.sol、RolesAuthority.sol、RolesUtil.sol、Access.sol、IToken.sol、constants.sol、errors.sol、types.sol（+ Teller.sol、ERC20.sol、OZ Initializable / UUPSUpgradeable / ERC1967Upgrade / ERC1967Proxy 作为交叉引用）
- 限制: 本机无 solc（探针输出：solc: command not found；No module named solcx），且禁止联网安装，因此未做编译期复核（未验证 compiler warning、storage layout、以及 bytes32(1 << role) 的字面量类型推断）
- 链上状态未读取（proxy 的 owner / minterAllowance / RolesAuthority 的 capability 配置均未核验），因此「是否已被利用」与「部署是否原子初始化」无法定论

## 结论摘要

| 编号 | 标题 | 严重度 | 置信度 |
|---|---|---|---|
| F-01 | mint 权限完全脱离 Access 角色体系 + 初始 minter 无限增发额度 | Medium | 确定 |
| F-02 | burn(address,uint256) 授权与额度语义缺陷（不扣减 / 不限账户） | Medium | 确定 |
| F-03 | incrementMinterAllowance 的 capability 等价于 setMinterAllowance（选择器权限错配） | Medium | 确定 |
| F-04 | RolesAuthority.initialize 直接写 owner，初始管理员无事件 | Medium | 确定 |
| F-05 | fund admin 的 transferFrom 分支绕过 allowance 与接收方资格校验 | Medium | 确定 |
| F-06 | 权限根信任与升级授权跨合约分离，且均为单一 owner（无双签 / 无时间锁） | Medium | 推测 |
| F-07 | ERC1967Proxy 未原子初始化即可被抢注（部署期接管） | Medium | 推测 |
| F-08 | renounceOwnership 导致 RolesAuthority 永久停摆 | Low | 确定 |
| F-09 | 事件缺失 / 失效清单 | Low | 确定 |
| F-10 | 零地址与参数校验缺失；转入 address(0) 破坏 ΣbalanceOf == totalSupply 不变量 | Low | 确定 |
| F-11 | FUND_ADMIN 角色授予权与升级权集中于同一 owner | Low | 确定 |
| F-12 | setPublicCapability 无自保护（可开放 authority 自身敏感 selector） | Info | 确定 |
| F-13 | EIP-2612 permit 未做 low-s / 签名可塑性校验 | Info | 确定 |

---

## F-01 mint 权限完全脱离 Access 角色体系 + 初始 minter 无限增发额度

**严重度**: Medium
**涉及文件与行号**: _runtime_cache/arc_verified_src/USYC_mainnet_impl__src__core__coins__YieldCoin.sol:99-115（initialize）、:149-159（mint）；USYC_mainnet_impl__src__core__entitlements__Access.sol:74-76（_assertPermission）；USYC_mainnet_impl__src__config__constants.sol:36（ROLE_TOKEN_MINTER 定义但全项目未使用）

**代码片段**:
```soliditysolidity
 99:    function initialize(string memory _name, string memory _symbol, uint8 _dec, address _owner, address _minter)
100:        external
101:        initializer
102:    {
103:        if (_owner == address(0)) revert BadAddress();
104:        if (_minter == address(0)) revert BadAddress();
...
112:        minterAllowance[_minter] = type(uint256).max;
...
149:    function mint(address _to, uint256 _amount) external returns (bool) {
150:        uint256 allowed = minterAllowance[msg.sender]; // Saves gas for limited approvals.
151:        if (allowed != type(uint256).max) minterAllowance[msg.sender] = allowed - _amount;
152:
153:        // checking that recipient has permissions to hold/transfer token
154:        _assertCanReceive(address(this), _to);
155:
156:        _mint(_to, _amount);
157:
158:        return true;
159:    }
```

**为什么是问题（可达路径）**:
1. mint 的唯一门槛是 `minterAllowance[msg.sender]`（第 150-151 行），函数体内**没有** `_assertPermission()` / `_assertFundAdmin()`（对比同文件 burn(uint256) 第 166 行有 `_assertPermission`）。因此增发权限与 Access / RolesAuthority 的角色体系完全解耦：即使把该 minter 的 ROLE_TELLER、ROLE_TOKEN_MINTER（constants.sol:36 定义了但 src 内无任何引用）与全部 capability 一并撤销，mint 仍然可用；停发只能依赖 setMinterAllowance（又需要 token 上的 setMinterAllowance(address,uint256) capability，见 F-03）。
2. 初始 minter 的额度是 `type(uint256).max`（第 112 行），第 151 行的 `allowed != type(uint256).max` 分支使该额度**永不衰减** → 初始 minter 可无限增发 USYC，totalSupply 与各 balanceOf 同步膨胀，持有人份额被无上限稀释。
3. 增发路径没有专用事件（MinterConfigured 定义于 :49，仅在 :230 的 setMinterAllowance 发出），链上只能看到 `Transfer(address(0), to, amount)`（ERC20.sol:105），监控侧难以与正常申购铸币区分。
4. `_assertCanReceive(address(this), _to)`（第 154 行）只校验接收方是否有 transfer 资格，不构成对增发方的约束。

**修复建议**:
- mint 增加 `_assertPermission(msg.sender)`，或改为显式绑定 `ROLE_TOKEN_MINTER`（constants.sol:36 已预留该角色）；
- 初始 minter 额度改为有上限定额，用 incrementMinterAllowance 按需放量；
- 增加 Mint / SupplyExpanded 事件，与申购铸币区分；
- 额度耗尽时显式 `revert BadAmount()`（errors.sol:24 已定义但此处未使用），不要依赖第 151 行的下溢。

**置信度**: 确定（代码行为）；「初始 minter 为受信任 Teller」属部署假设，需链上核对 minterAllowance。

---

## F-02 burn(address,uint256) 授权与额度语义缺陷（不扣减 / 不限账户）

**严重度**: Medium
**涉及文件与行号**: USYC_mainnet_impl__src__core__coins__YieldCoin.sol:177-184、:192-194；USYC_mainnet_impl__src__core__tellers__Teller.sol:249

**代码片段**:
```soliditysolidity
177:    function burn(address _from, uint256 _amount) public {
178:        if (minterAllowance[msg.sender] == 0) revert NoAccess();
179:
180:        // checking that recipient has permissions to hold/transfer token
181:        _assertCanReceive(address(this), _from);
182:
183:        _burn(_from, _amount);
184:    }
...
192:    function burnFor(address _from, uint256 _amount) external {
193:        burn(_from, _amount);
194:    }
```

**为什么是问题（可达路径）**:
1. 第 178 行只判断额度**非零**，既不扣减额度，也不限定 _from 必须属于调用者或其授权范围 → 任何持有非零额度的地址（哪怕额度只有 1 个最小单位）都能反复销毁**任意持有人**的 USYC 份额，且销毁不消耗额度。配合 ERC20.sol:108-118 的 _burn（同步减少 totalSupply），受害者份额凭空消失且无法追回。
2. mint 扣减额度而 burn(address,uint256) 不扣减，两者语义不对称：Teller 每次申购走 `share.mint(receiver, shares)`（Teller.sol:187，消耗额度），每次赎回走 `share.burn(account, shares)`（Teller.sol:249，要求额度 > 0）。若 Teller 使用有限额度，额度会被申购单向耗尽，耗尽后 Teller 的 share.burn 永久 revert → **赎回通道关闭**，只能靠 setMinterAllowance 补救。
3. 第 181 行 `_assertCanReceive(address(this), _from)` 在 burn 路径上语义错位：它检查的是「_from 是否有权调用 transfer」，却被当作「可销毁性」检查。若某持有人因权限撤销而不再具备 transfer capability，其份额将**永远无法被 minter 销毁**（资产锁定）。
4. 授权口径三分裂：burn(uint256) 用 `_assertPermission`（:166），burn(address,uint256) 用「额度非零」（:178），mint 用额度（:150）——同名 burn 的两个重载使用完全不同的授权模型，集成时易误用。

**修复建议**:
- burn(address,uint256) 改为扣减额度（或引入独立的 burnAllowance），并限定 _from 属于调用者或经其授权；
- 用 `_assertFundAdmin()` / ROLE_TOKEN_MINTER 显式授权销毁，而不是「额度 != 0」；
- 统一 mint / burn 的额度计费方向；
- 销毁前用「是否可持有 / 可转移」以外的正确判据（例如余额存在性 + 授权）替代 _assertCanReceive。

**置信度**: 确定

---

## F-03 incrementMinterAllowance 的 capability 等价于 setMinterAllowance（选择器权限错配）

**严重度**: Medium
**涉及文件与行号**: USYC_mainnet_impl__src__core__coins__YieldCoin.sol:225-244；USYC_mainnet_impl__src__core__entitlements__Access.sol:74-76；USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:63-65、:111-118

**代码片段**:
```soliditysolidity
225:    function setMinterAllowance(address _minter, uint256 _amount) public {
226:        _assertPermission(msg.sender);
227:
228:        if (_minter == address(0)) revert BadAddress();
...
232:        minterAllowance[_minter] = _amount;
233:    }
...
240:    function incrementMinterAllowance(address _minter, uint256 _amount) external {
241:        uint256 current = minterAllowance[_minter];
242:
243:        setMinterAllowance(_minter, current + _amount);
244:    }
```

**为什么是问题（可达路径）**:
- `_assertPermission(addr)` 的实现是 `_assertCanCall(addr, address(this), msg.sig)`（Access.sol:74-76），即按 **(target, selector)** 二元组查 capability（RolesAuthority.sol:63 isCapabilityPublic[target][functionSig]、:65 getRolesWithCapability[target][functionSig]）。
- 因此 `setMinterAllowance(address,uint256)` 与 `incrementMinterAllowance(address,uint256)` 是**两个不同的 capability**。若运维只把「增量授权」的 selector 授予某个受限角色（例如限额管理员），该角色调用 increment 时会进入 setMinterAllowance 的 **internal** 调用（internal 调用不重复鉴权，第 226 行只在外部入口生效），并可传入 type(uint256).max - current 把任意地址的额度直接拉满 → 授权边界与函数名表达的意图不一致（「只能小步放量」实际等价于「可任意设置额度」）。
- 同理 decrementMinterAllowance(address,uint256)（:251-256）也落到 setMinterAllowance，因此「可减额」的 selector 也能被用来覆盖为任意值。
- 后果：被授予 narrow capability 的角色可自行把某个地址（含自己）的增发额度拉满，绕过 F-01 所述的额度上限意图。

**修复建议**:
- 三个入口共用一个 internal _setMinterAllowance，把权限判定上移到该 internal 函数之上，保证「能增量」必然蕴含「能设置」，或反之明确收敛为同一 selector；
- 若确需区分增量与设置，则增量应带单次上限 / 白名单 minter 集合，并使用独立 capability + 事件；
- 在 RolesAuthority 侧增加「同一 target 上等价入口共享 capability」的配置约定或校验。

**置信度**: 确定

## F-04 RolesAuthority.initialize 直接写 owner，初始管理员无事件

**严重度**: Medium
**涉及文件与行号**: USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:51-55；USYC_mainnet_impl__src__core__entitlements__Ownable.sol:88-94

**代码片段**:
```soliditysolidity
// RolesAuthority.sol
 51:    function initialize(address _owner) external initializer {
 52:        if (_owner == address(0)) revert BadAddress();
 53:
 54:        owner = _owner;
 55:    }
```
```soliditysolidity
// Ownable.sol
 88:    function _transferOwnership(address newOwner) internal virtual {
 89:        delete pendingOwner;
 90:
 91:        emit OwnershipTransferred(owner, newOwner);
 92:
 93:        owner = newOwner;
 94:    }
```

**为什么是问题（可达路径）**:
- Ownable 的规范入口 _transferOwnership 会 emit OwnershipTransferred（Ownable.sol:91），但 RolesAuthority.initialize 绕过它直接写 storage → 部署后链上**没有任何 OwnershipTransferred(0 → _owner) 记录**，区块浏览器 / 监控 / IR 无法发现初始管理员是谁，也无法在初始化阶段发现被植入的恶意管理员（可与 F-07 的抢注场景叠加：被抢注者同样不产生事件）。
- 同时 pendingOwner 未被清理（Ownable.sol:37），与两段式所有权转移的状态机不一致。
- 该合约是 YieldCoin 全部权限判定的来源（Access.sol:33 `RolesAuthority public immutable authority`），其初始管理员失陷 = 全基金权限失陷，因此「初始管理员不可审计」的影响面较大。

**修复建议**:
- 改为 `_transferOwnership(_owner);`；
- 增加 AuthorityInitialized(address owner) 之类的可索引痕迹；
- 部署后用脚本断言 owner() 为预期地址并留存链上证据。

**置信度**: 确定

---

## F-05 fund admin 的 transferFrom 分支绕过 allowance 与接收方资格校验

**严重度**: Medium
**涉及文件与行号**: USYC_mainnet_impl__src__core__coins__YieldCoin.sol:128-147；USYC_mainnet_impl__src__core__entitlements__Access.sol:90-92

**代码片段**:
```soliditysolidity
128:    function transferFrom(address _from, address _to, uint256 _amount) public virtual override returns (bool) {
129:        if (_isFundAdmin()) {
130:            balanceOf[_from] -= _amount;
131:
132:            // Cannot overflow because the sum of all user
133:            // balances can't exceed the max uint256 value.
134:            unchecked {
135:                balanceOf[_to] += _amount;
136:            }
137:
138:            emit Transfer(_from, _to, _amount);
139:
140:            return true;
141:        } else {
142:            _assertPermission(msg.sender);
143:            _assertCanReceive(address(this), _from, _to);
144:
145:            return super.transferFrom(_from, _to, _amount);
146:        }
147:    }
```

**为什么是问题（可达路径）**:
- admin 分支（第 129-140 行）**既不检查** allowance[_from][msg.sender]（非 admin 分支走 ERC20.sol:74-90 的 allowance 扣减），**也不调用** _assertCanReceive(address(this), _from, _to)（非 admin 分支第 143 行会检查 _from 与 _to 双方的 transfer 资格）→ 基金管理员可把任意持有人的 USYC 余额直接转出，并可转入**不具备 transfer 资格**的地址。
- 该分支的存在本身说明「接收方 / 转出方资格」是本合约的强约束（Access.sol:82-92 两个重载），admin 分支与之不一致，属于授权模型内部的缺口。
- 结合 F-01 / F-03：取得 setMinterAllowance capability 的角色 + 取得 ROLE_FUND_ADMIN（constants.sol:37）即可组合出「任意转移任意人余额」的完整能力，而这两项权限的授予路径分别在 YieldCoin 与 RolesAuthority 两侧独立配置，缺少交叉约束。
- 说明：第 134-136 行的 unchecked 加法在「ΣbalanceOf ≤ totalSupply」成立时不溢出，但若叠加 F-10 的转入 address(0) 场景，该不变量会被破坏。

**修复建议**:
- admin 分支至少保留 _assertCanReceive(address(this), _to)（接收方资格），或限定 _from 只能是金库 / 公共地址；
- 明确 admin 的转移上限与单笔 / 单日额度，并发出专用事件（含操作人与来源地址）；
- 考虑把 admin 转账能力放到 Teller 侧金库逻辑内，而不是币层。

**置信度**: 确定

---

## F-06 权限根信任与升级授权跨合约分离，且均为单一 owner（无双签 / 无时间锁）

**严重度**: Medium
**涉及文件与行号**: USYC_mainnet_impl__src__core__coins__YieldCoin.sol:274-282；USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:197-205、:103-118、:131-136；USYC_mainnet_impl__src__core__entitlements__Access.sol:33；USYC_mainnet_impl__src__core__entitlements__Ownable.sol:45-47

**代码片段**:
```soliditysolidity
// YieldCoin.sol
274:    function _authorizeUpgrade(
275:        address /*newImplementation*/
276:    )
277:        internal
278:        virtual
279:        override
280:    {
281:        _assertOwner();
282:    }
```
```soliditysolidity
// RolesAuthority.sol
103:    function setPublicCapability(address target, bytes4 functionSig, bool enabled) public virtual {
104:        _assertPermissions();
...
111:    function setRoleCapability(uint8 role, address target, bytes4 functionSig, bool enabled) public virtual {
112:        role == type(uint8).max ? _assertOwner() : _assertPermissions();
...
197:    function _authorizeUpgrade(
198:        address /*newImplementation*/
199:    )
200:        internal
201:        view
202:        override
203:    {
204:        _assertOwner();
205:    }
```

**为什么是问题（可达路径）**:
1. YieldCoin 的升级权归 YieldCoin 自己的 Ownable.owner（Ownable.sol:36）；而 YieldCoin 的全部权限判定来自 authority（Access.sol:33，immutable 指向 RolesAuthority）。RolesAuthority 本身也是 UUPS 可升级合约，其升级权归**另一个** owner（RolesAuthority.sol:197-205）。两把私钥彼此独立：任一侧失陷即可单点作恶。
2. RolesAuthority owner 的破坏路径（无需触碰 YieldCoin owner）：setPublicCapability（:103-109）把任意 target/selector 标记为 public；setUserRole（:131-136）给自己授予 ROLE_FUND_ADMIN（= type(uint8).max，constants.sol:37）→ 立即获得 YieldCoin.sweep（YieldCoin.sol:206-214）、Teller.setTreasury / setOracle / setFees / setLimits（:620-692）、以及 YieldCoin.transferFrom 的 admin 分支（F-05）→ 可转走投资者份额、改掉预言机与费率、把资产扫到任意持 ROLE_RESERVES 的地址。
3. YieldCoin owner 的破坏路径：直接 upgradeTo 一个带后门的实现（UUPSUpgradeable.sol:66-82，无时间锁、无多签、无 pending-implementation 延迟），可一键接管全部份额逻辑。
4. 两个 _authorizeUpgrade 都只做 _assertOwner()（Ownable.sol:45-47 单地址比较），没有 timelock / 多签 / 事件化延迟；且 RolesAuthority 的 owner 同时掌握「最高角色授予权」（:112、:132、:145 中 role == 255 走 _assertOwner）与「升级权」（:204）。

**修复建议**:
- 两个合约的 owner 统一指向同一个 multisig / timelock；对升级引入至少 24-48h 延迟 + pending implementation 事件；
- RolesAuthority：禁止 setPublicCapability(address(this), <敏感 selector>, true)；对 role == type(uint8).max 的授予要求 timelock；
- 明确记录「YieldCoin.owner 与 RolesAuthority.owner」的治理关系（是否同址、是否共管），并在部署脚本中断言。

**置信度**: 推测（代码路径确定；「两个 owner 是否同址 / 同管」取决于链上部署配置，未核验）

---

## F-07 ERC1967Proxy 未原子初始化即可被抢注（部署期接管）

**严重度**: Medium
**涉及文件与行号**: USYC_mainnet__@openzeppelin__contracts__proxy__ERC1967__ERC1967Proxy.sol:22-24；USYC_mainnet__@openzeppelin__contracts__proxy__ERC1967__ERC1967Upgrade.sol:59-64；USYC_mainnet_impl__src__core__coins__YieldCoin.sol:99-115；USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:51-55

**代码片段**:
```soliditysolidity
// ERC1967Proxy.sol
22:    constructor(address _logic, bytes memory _data) payable {
23:        _upgradeToAndCall(_logic, _data, false);
24:    }
```
```soliditysolidity
// ERC1967Upgrade.sol
59:    function _upgradeToAndCall(address newImplementation, bytes memory data, bool forceCall) internal {
60:        _upgradeTo(newImplementation);
61:        if (data.length > 0 || forceCall) {
62:            Address.functionDelegateCall(newImplementation, data);
63:        }
64:    }
```

**为什么是问题（可达路径）**:
- ERC1967Proxy 仅当构造参数 _data 非空时才做初始化 delegatecall（ERC1967Upgrade.sol:61）。若部署脚本传入空 _data，proxy 的 _initialized 仍为 0 → 任何人可抢先调用外部 YieldCoin.initialize(name, symbol, dec, _owner, _minter)（:99，initializer 守卫此时仍放行），把自己设为 owner 并把 minterAllowance[自己] = type(uint256).max（:112）→ 单笔交易即取得铸币权 + 升级权。
- 同样的抢注面存在于 RolesAuthority.initialize(address _owner)（:51-55，被抢注者还不产生 OwnershipTransferred 事件，见 F-04）→ 抢注者直接成为角色管理员，可任意授予自己 ROLE_FUND_ADMIN。
- 实现合约本身是安全的：构造函数调用了 _disableInitializers()（YieldCoin.sol:92、RolesAuthority.sol:44、Teller.sol:136），故风险只存在于 proxy 层未初始化状态。
- 因此**必须**核对部署交易是否携带 initialize calldata；本报告无法从源码判定（未读链上状态）。

**修复建议**:
- 部署脚本强制以 proxy 构造参数传入 initialize calldata（同 tx 原子完成）；部署后立即断言 owner() != 0 且 minterAllowance 与预期一致；
- 或在 initialize 内要求 msg.sender == 预期部署者 / 使用一次性部署 salt；
- 加部署后监控：任何对 initialize 的调用都应告警。

**置信度**: 推测（源码层面确定「未初始化即可接管」，是否成立取决于部署参数，需链上核实）

## F-08 renounceOwnership 导致 RolesAuthority 永久停摆

**严重度**: Low
**涉及文件与行号**: USYC_mainnet_impl__src__core__entitlements__Ownable.sol:79-82；USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:181-187、:155-159、:68/74/84

**代码片段**:
```soliditysolidity
// Ownable.sol
79:    function renounceOwnership() public virtual {
80:        _assertOwner();
81:        _transferOwnership(address(0));
82:    }
```
```soliditysolidity
// RolesAuthority.sol
181:    function unpause() public {
182:        _assertOwner();
183:
184:        paused = false;
185:
186:        emit Unpaused(msg.sender);
187:    }
```

**为什么是问题（可达路径）**:
- 放弃所有权后 owner == address(0)，而地址 0 永远无法发起交易 → unpause()（:182）永远不可用。一旦 paused = true，RolesAuthority 的三个查询函数全部 revert（:68 doesUserHaveRole、:74 doesRoleHaveCapability、:84 canCall）→ **全协议资金流转永久停摆**（Access.sol:99/107 的断言随之 revert），且 revokeRole（:155-159，依赖 doesUserHaveRole）在暂停期间也无法自救；role == 255 的 setUserRole（:132）同样永久失效。
- 对 YieldCoin / Teller，放弃所有权意味着**永久丧失升级能力**（_authorizeUpgrade 依赖 _assertOwner），后续无法修复任何漏洞，属于不可逆风险。

**修复建议**:
- RolesAuthority 覆写 / 禁用 renounceOwnership，或提供与 owner 解耦的恢复路径（例如固定 Guardian 可 unpause）；
- unpause 增加「暂停超时自动恢复」或双签恢复；
- 部署后明确禁止调用 renounceOwnership（监控告警）。

**置信度**: 确定

---

## F-09 事件缺失 / 失效清单

**严重度**: Low
**涉及文件与行号**: USYC_mainnet_impl__src__core__coins__YieldCoin.sol:46-58、:99-115、:149-159、:230；USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:54

**代码片段**:
```soliditysolidity
// YieldCoin.sol — 声明但全项目从不 emit 的事件（46-58）
46:    event TellerSet(address teller, address newTeller);
47:    event UnderlyingSet(address token);
48:    event Sweep(address indexed recipient, address token, uint256 amount);
49:    event MinterConfigured(address minter, uint256 amount);
51:    /// @notice ***DEPRECATED***
52:    event FeeRecipientSet(address recipient, address newRecipient);
53:    event ManagementFeeSet(uint256 managementFee, uint256 newManagementFee);
54:    event OracleSet(address oracle, address newOracle);
55:    event TradeToFiat(address indexed recipient, address token, uint256 amount);
56:    event Deposit(address indexed from, uint256 amount);
57:    event Withdrawal(address indexed to, uint256 amount);
58:    event FeeProcessed(address indexed recipient, uint256 fee);
```

**为什么是问题（可达路径）**:
1. initialize（第 112 行）给初始 minter 授予 type(uint256).max 额度，但**不 emit MinterConfigured**（该事件只在 :230 的 setMinterAllowance 发出）→ 初始增发授权在链上无任何事件痕迹，只能靠读取状态发现。
2. mint（:149-159）只 emit ERC20 的 Transfer(0x0, to, amount)，无「增发 / 额度消耗」事件，与 Teller 正常申购铸币不可区分（F-01 的监控缺口）。
3. YieldCoin 中 9 个事件（46-58，含 6 个标注 DEPRECATED 的）**在整个 src 内从未被 emit**（全量 grep 仅在 Teller.sol 出现同名 OracleSet / TreasurySet / FeeRecipientSet，语义不同）→ 索引器若按这些事件构建 USYC 的持仓 / 费用视图，会得到永久空数据；标注 DEPRECATED 却仍保留声明也易误导。
4. RolesAuthority.initialize 直接写 owner，无 OwnershipTransferred（见 F-04）。
5. 对照（不属于缺失范围）：ERC20 Transfer / Approval（ERC20.sol:14-16）、OwnershipTransferred（Ownable.sol:29-30）、UserRoleUpdated / PublicCapabilityUpdated / RoleCapabilityUpdated / Paused / Unpaused（RolesAuthority.sol:29-37）、Upgraded / AdminChanged（ERC1967Upgrade.sol:47-48、112-113）均已正确 emit。

**修复建议**:
- initialize 中 emit MinterConfigured(_minter, type(uint256).max)；mint 增加 Mint(from = address(0), to, amount, allowanceUsed)；
- 删除真正废弃的事件声明（保留文档注释即可），避免索引器误用；
- RolesAuthority.initialize 走 _transferOwnership（见 F-04）。

**置信度**: 确定

---

## F-10 零地址与参数校验缺失；转入 address(0) 破坏 ΣbalanceOf == totalSupply 不变量

**严重度**: Low
**涉及文件与行号**: USYC_mainnet_impl__src__core__coins__YieldCoin.sol:99-115、:196-198、:206-214；USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:103-118、:131-136；USYC_mainnet_impl__src__core__coins__ERC20.sol:8、:52-58、:60-72、:74-90

**代码片段**:
```soliditysolidity
// ERC20.sol
 8: /// @dev Do not manually set balances without updating totalSupply, as the sum of all user balances must not exceed it.
...
52:    function approve(address spender, uint256 amount) public virtual returns (bool) {
53:        allowance[msg.sender][spender] = amount;
...
60:    function transfer(address to, uint256 amount) public virtual returns (bool) {
61:        balanceOf[msg.sender] -= amount;
...
65:        unchecked {
66:            balanceOf[to] += amount;
67:        }
```
```soliditysolidity
// YieldCoin.sol
196:    function decimals() public view returns (uint8) {
197:        return uint8(_decimals);
198:    }
...
206:    function sweep(address _token, uint256 _amount, address _recipient) external virtual {
207:        _assertFundAdmin();
208:
209:        if (!authority.doesUserHaveRole(_recipient, ROLE_RESERVES)) revert NotPermissioned();
```

**为什么是问题（可达路径）**:
1. ERC20.transfer / transferFrom（:60-72、:74-90）**允许 _to == address(0)**：balanceOf[0] 增长而 totalSupply 不变 → 违反 ERC20.sol:8 明确写下的「ΣbalanceOf ≤ totalSupply」不变量。YieldCoin 覆写的 transfer / transferFrom（:121-147）同样未拦截零地址。后果：按 totalSupply 计算份额净值 / 费率的集成方与指数会失真；transferFrom 的 admin 分支（第 129-140 行，unchecked 加法）叠加上游被破坏的不变量后，balanceOf 总量可能超过 totalSupply。
2. approve（:52-58）不校验 spender != address(0)（把额度批给零地址等于永久锁死该 allowance）。
3. YieldCoin.sweep（:206-214）不校验 _token != address(0)（靠 SafeERC20 / Address.isContract 兜底 revert）与 _recipient != address(0)（只查 ROLE_RESERVES，而角色表可被授予 address(0) → 资产扫到黑洞）。
4. YieldCoin.initialize（:99-115）不校验 _name / _symbol 非空，也不限制 _dec（uint8 → decimals() 直接截断返回，:196-198），可写入 0~255 的异常精度。
5. RolesAuthority.setRoleCapability / setUserRole（:103-118、:131-136）不校验 target / user != address(0)；setPublicCapability 允许把 address(0) 的 selector 设为 public（语义无意义但会污染配置）。

**修复建议**:
- ERC20.transfer / transferFrom 增加 require(to != address(0))（OpenZeppelin ERC20 的做法），或显式实现「转零地址 = burn」并同步 totalSupply；
- approve 拒绝零地址 spender；
- sweep 增加 _token != address(0) 与 _recipient != address(0) 校验；
- initialize 校验 name / symbol 非空、_dec <= 18；
- RolesAuthority 的配置类函数拒绝零地址 target / user。

**置信度**: 确定

---

## F-11 FUND_ADMIN 角色授予权与升级权集中于同一 owner

**严重度**: Low
**涉及文件与行号**: USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:111-118、:131-136、:138-153、:197-205；USYC_mainnet_impl__src__config__constants.sol:37

**代码片段**:
```soliditysolidity
// RolesAuthority.sol
111:    function setRoleCapability(uint8 role, address target, bytes4 functionSig, bool enabled) public virtual {
112:        role == type(uint8).max ? _assertOwner() : _assertPermissions();
...
131:    function setUserRole(address user, uint8 role, bool enabled) public virtual {
132:        if (role == type(uint8).max) _assertOwner();
133:        else _assertPermissions();
...
138:    function setUserRoleBatch(address[] memory users, uint8[] memory roles, bool[] memory enabled) public virtual {
139:        _assertPermissions();
...
145:            if (roles[i] == type(uint8).max) _assertOwner();
```
```soliditysolidity
// constants.sol
37: uint8 constant ROLE_FUND_ADMIN = type(uint8).max;
```

**为什么是问题（可达路径）**:
- ROLE_FUND_ADMIN = 255（constants.sol:37）。凡涉及该角色的配置（setRoleCapability :112、setUserRole :132、setUserRoleBatch :145）都要求 _assertOwner()，而同一个 owner 还是 RolesAuthority 的升级授权者（:197-205）→ 「最高角色授予权 + 升级权」集中于单把私钥，无双签、无时间锁；失陷即等于同时打开 F-06 第 2 条路径（自授 ROLE_FUND_ADMIN）与「改实现」两条路。
- setUserRoleBatch（:138-153）的权限判定是**逐条**的：只有当某条 roles[i] == 255 时才校验 owner，其余条目只要调用者有 setUserRoleBatch capability 即可 → 该 capability 本身等价于「批量授予除 FUND_ADMIN 外的全部角色」，包括 ROLE_ENTITLEMENTS（:111 的 capability 配置权）。应在文档 / 事件中显式标注该 capability 的爆炸半径。

**修复建议**:
- owner 设为 timelock / multisig；对 role == 255 的授予加延迟与专用事件；
- 记录并公示 setUserRoleBatch capability 的持有者；
- 或拆分「角色管理员」与「高权角色授予管理员」两种身份。

**置信度**: 确定

## F-12 setPublicCapability 无自保护（可开放 authority 自身敏感 selector）

**严重度**: Info
**涉及文件与行号**: USYC_mainnet_impl__src__core__entitlements__RolesAuthority.sol:103-109、:99-101

**代码片段**:
```soliditysolidity
103:    function setPublicCapability(address target, bytes4 functionSig, bool enabled) public virtual {
104:        _assertPermissions();
105:
106:        isCapabilityPublic[target][functionSig] = enabled;
107:
108:        emit PublicCapabilityUpdated(target, functionSig, enabled);
109:    }
```

**为什么是问题（可达路径）**:
- setPublicCapability 不区分 target：一次误配（或持该 capability 的账号被诱导调用）即可把 authority 自身的 setRoleCapability / setUserRole / setPublicCapability selector 标记为 public → 全局角色管理对所有地址开放，且无人可阻止（虽然可以再关回去，但期间处于敞口状态）。
- 结合 F-06：这是 RolesAuthority owner 之外，持该 capability 的角色最省事的提权路径。

**修复建议**: 禁止 target == address(this) 的敏感 selector（setRoleCapability / setUserRole / setUserRoleBatch / setPublicCapability）被设为 public，或对这类操作强制走 owner / timelock。

**置信度**: 确定

---

## F-13 EIP-2612 permit 未做 low-s / 签名可塑性校验

**严重度**: Info
**涉及文件与行号**: USYC_mainnet_impl__src__core__coins__ERC20.sol:124-161；USYC_mainnet_impl__src__core__coins__YieldCoin.sol:262-264

**代码片段**:
```soliditysolidity
124:    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
125:        public
126:        virtual
127:    {
128:        require(deadline >= block.timestamp, "PERMIT_DEADLINE_EXPIRED");
...
133:            address recoveredAddress = ecrecover(
...
153:                v,
154:                r,
155:                s
156:            );
157:
158:            require(recoveredAddress != address(0) && recoveredAddress == owner, "INVALID_SIGNER");
159:
160:            allowance[recoveredAddress][spender] = value;
161:        }
```

**为什么是问题（可达路径）**:
- ecrecover 不拒绝 s > secp256k1n/2 的高位签名，同一份签名存在两个有效表示；虽然 nonce 每次自增（:144 nonces[owner]++）使重复提交只能成功一次，但对依赖「唯一签名」做去重 / 重放保护的前端或聚合器，仍可能因可塑性签名产生歧义或重放失败。
- 附带确认（无缺陷）：recoveredAddress != address(0) 防止了 ecrecover 返回零地址的误判；YieldCoin 的 DOMAIN_SEPARATOR（:262-264）在 chainid 变化时重算，且 initialize 中 name 先赋值（:108）后计算分隔符（:114），顺序正确。

**修复建议**: 增加 require(uint256(s) <= secp256k1n/2) 检查，或改用 OpenZeppelin 的 ECDSA 库。

**置信度**: 确定

---

## 已核查且无问题的方向（附核查点）

1. **重初始化保护（核查点：initializer 一次性守卫 + 实现合约锁定）**：YieldCoin.sol:99-101、RolesAuthority.sol:51、Teller.sol:145 均带 initializer 修饰；OZ Initializable.sol:83-98 的守卫为 _initialized < 1；三个
