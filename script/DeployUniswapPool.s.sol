// SPDX-License-Identifier: MIT
pragma solidity 0.8.26; // matches MusnadAccessHook / uniswap-hooks BaseHook

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {IHooks} from "@uniswap/v4-core/src/interfaces/IHooks.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";
import {ModifyLiquidityParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {PoolModifyLiquidityTest} from "@uniswap/v4-core/src/test/PoolModifyLiquidityTest.sol";

import {MusnadAccessHook} from "../src/MusnadAccessHook.sol";
import {IPoolAccessGate} from "../src/interfaces/IPoolAccessGate.sol";
import {MockAUDD, MockMMF} from "../src/mocks/MockERC20Token.sol";

/// @dev Minimal, self-contained CREATE2 hook-address miner (inlined to avoid the
///      nested-lib import path). Finds a salt whose CREATE2 address carries exactly
///      the requested hook-permission flag bits in its low 14 bits.
library HookMiner {
    uint160 internal constant FLAG_MASK = uint160((1 << 14) - 1);
    // The canonical deterministic CREATE2 factory Foundry routes `new{salt}` through.
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    uint256 internal constant MAX_LOOP = 160_444;

    function find(uint160 flags, bytes memory creationCode, bytes memory args)
        internal
        view
        returns (address hookAddress, bytes32 salt)
    {
        flags = flags & FLAG_MASK;
        bytes memory initcode = abi.encodePacked(creationCode, args);
        bytes32 initHash = keccak256(initcode);
        for (uint256 s; s < MAX_LOOP; s++) {
            hookAddress = address(
                uint160(uint256(keccak256(abi.encodePacked(bytes1(0xFF), CREATE2_DEPLOYER, s, initHash))))
            );
            if (uint160(hookAddress) & FLAG_MASK == flags && hookAddress.code.length == 0) {
                return (hookAddress, bytes32(s));
            }
        }
        revert("HookMiner: no salt found");
    }
}

/// @notice Brings up the credential-gated UniswapV4 demo pool on an EVM chain
///         (Base Sepolia in the pilot):
///           1. deploy mock AUDD (AUD stablecoin) + MMF (a tokenized AUD money-market fund; the
///              credential-gated regulated RWA side of the pool),
///           2. CREATE2-mine + deploy the MusnadAccessHook (BEFORE_SWAP flag) against a gate,
///           3. initialize the pool at 1:1,
///           4. seed liquidity via a script-deployed PoolModifyLiquidityTest (LP add is NOT
///              gated - the hook only gates swaps - so the deployer can seed freely).
///
/// The gate address is supplied by env, so the same script works with either the
/// ONCHAINID/ERC-3643 `OnchainIdAccessGate` (the demo default) or the fallback
/// `PoolAccessRegistry`.
///
/// Env:
///   POOL_MANAGER      - v4 PoolManager (Base Sepolia: 0x05E73354cFDd6745C338b50BcFDfA3Aa6fA03408)
///   POOL_ACCESS_GATE  - deployed IPoolAccessGate (OnchainIdAccessGate or PoolAccessRegistry)
///   POOL_FEE          - LP fee in hundredths of a bip (optional; default 3000 = 0.30%)
///   POOL_LIQUIDITY    - liquidityDelta to seed (optional; default 1e18)
contract DeployUniswapPool is Script {
    // sqrt(1) * 2^96: a 1:1 starting price (mock tokens, so price is nominal).
    uint160 internal constant SQRT_PRICE_1_1 = 79228162514264337593543950336;
    int24 internal constant TICK_SPACING = 60;
    // Wide, tick-spacing-aligned range (+/- 6000 ticks ~ 0.55x..1.82x price).
    int24 internal constant TICK_LOWER = -6000;
    int24 internal constant TICK_UPPER = 6000;

    function run() external {
        IPoolManager manager = IPoolManager(vm.envAddress("POOL_MANAGER"));
        IPoolAccessGate gate = IPoolAccessGate(vm.envAddress("POOL_ACCESS_GATE"));
        uint24 fee = uint24(vm.envOr("POOL_FEE", uint256(3000)));
        uint256 liquidity = vm.envOr("POOL_LIQUIDITY", uint256(1e18));

        vm.startBroadcast();

        // 1. Mock tokens (open faucet mint).
        MockAUDD audd = new MockAUDD();
        MockMMF mmf = new MockMMF();

        // 2. Mine + deploy the hook. Currencies must be sorted (currency0 < currency1).
        (Currency currency0, Currency currency1) = address(audd) < address(mmf)
            ? (Currency.wrap(address(audd)), Currency.wrap(address(mmf)))
            : (Currency.wrap(address(mmf)), Currency.wrap(address(audd)));

        // Extracted into its own frame: mining + deploying needs several locals and
        // this function is already at the stack limit (the liquidity struct below
        // fails to compile if anything more is held live here).
        MusnadAccessHook hook = _deployHook(manager, gate);

        // 3. Initialize the pool.
        PoolKey memory key = PoolKey({
            currency0: currency0,
            currency1: currency1,
            fee: fee,
            tickSpacing: TICK_SPACING,
            hooks: IHooks(address(hook))
        });
        manager.initialize(key, SQRT_PRICE_1_1);

        // 4. Seed liquidity. Mint generously + approve the modify-liquidity router,
        //    which pulls the exact token amounts during settlement.
        PoolModifyLiquidityTest lpRouter = new PoolModifyLiquidityTest(manager);
        audd.mint(msg.sender, 1e33);
        mmf.mint(msg.sender, 1e33);
        IERC20(address(audd)).approve(address(lpRouter), type(uint256).max);
        IERC20(address(mmf)).approve(address(lpRouter), type(uint256).max);
        lpRouter.modifyLiquidity(
            key,
            ModifyLiquidityParams({
                tickLower: TICK_LOWER,
                tickUpper: TICK_UPPER,
                liquidityDelta: int256(liquidity),
                salt: bytes32(0)
            }),
            ""
        );

        vm.stopBroadcast();

        console2.log("MockAUDD  :", address(audd));
        console2.log("MockMMF   :", address(mmf));
        console2.log("Hook      :", address(hook));
        console2.log("LP router :", address(lpRouter));
        console2.log("currency0 :", Currency.unwrap(currency0));
        console2.log("currency1 :", Currency.unwrap(currency1));
    }

    /// @dev Mine a salt whose CREATE2 address carries exactly BEFORE_SWAP_FLAG, then
    ///      deploy at it. Separate function so its locals do not occupy the caller's
    ///      stack frame.
    /// @param manager The v4 PoolManager.
    /// @param gate The access gate the hook consults.
    /// @return hook The deployed hook.
    function _deployHook(IPoolManager manager, IPoolAccessGate gate)
        internal
        returns (MusnadAccessHook hook)
    {
        // The hook admin holds DEFAULT_ADMIN / PAUSER / ROUTER_ADMIN. Deployer by
        // default so a local or testnet run needs no extra input; production should
        // pass the ops multisig (ADR-0072) via MUSNAD_HOOK_ADMIN, because this key can
        // pause the pool and allowlist routers.
        address hookAdmin = vm.envOr("MUSNAD_HOOK_ADMIN", msg.sender);
        bytes memory args = abi.encode(manager, gate, hookAdmin);
        (address hookAddr, bytes32 salt) =
            HookMiner.find(Hooks.BEFORE_SWAP_FLAG, type(MusnadAccessHook).creationCode, args);
        hook = new MusnadAccessHook{salt: salt}(manager, gate, hookAdmin);
        require(address(hook) == hookAddr, "hook address mismatch");
        console2.log("hook admin", hookAdmin);
        // The pool's router must be allowlisted or every routed swap reverts. The
        // deploy does NOT guess one: allowlisting is a trust decision (an allowlisted
        // router is believed when it names its caller), so it is an explicit
        // post-deploy step via setCompliantRouter.
        console2.log("NEXT: setCompliantRouter(<router>, true) before routed swaps work");
    }
}
