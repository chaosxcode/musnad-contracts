// SPDX-License-Identifier: MIT
pragma solidity 0.8.26; // matches MusnadAccessHook / uniswap-hooks BaseHook

import {Test} from "forge-std/Test.sol";
import {PoolManager} from "@uniswap/v4-core/src/PoolManager.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {IHooks} from "@uniswap/v4-core/src/interfaces/IHooks.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";
import {SwapParams, ModifyLiquidityParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {PoolSwapTest} from "@uniswap/v4-core/src/test/PoolSwapTest.sol";
import {PoolModifyLiquidityTest} from "@uniswap/v4-core/src/test/PoolModifyLiquidityTest.sol";
import {TickMath} from "@uniswap/v4-core/src/libraries/TickMath.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {MusnadAccessHook} from "../src/MusnadAccessHook.sol";
import {IPoolAccessGate} from "../src/interfaces/IPoolAccessGate.sol";
import {MockConfigurableERC20} from "../src/mocks/MockERC20Token.sol";

contract IntegrationGate is IPoolAccessGate {
    mapping(address => bool) public allow;

    function set(address a, bool v) external {
        allow[a] = v;
    }

    function isAllowed(address a) external view returns (bool) {
        return allow[a];
    }
}

/// @notice The hook against a REAL PoolManager and a REAL swap router.
///
/// @dev Why this file exists. Every other hook test calls `beforeSwap` directly
///      with a `sender` the test chose, which means they all assume the very thing
///      the access model depends on: that in Uniswap v4 the `sender` handed to
///      `beforeSwap` is the account that called `PoolManager.swap` and therefore
///      takes and settles the deltas. That premise was asserted from documentation,
///      never executed. If it were wrong, ADR-0081's design would be wrong and no
///      existing test would have noticed, because they all supply `sender` by hand.
///
///      So this stands up a genuine PoolManager, mines nothing (the hook is placed
///      at a flag-carrying address with `deployCodeTo`, which BaseHook's constructor
///      still validates), initialises a pool, adds real liquidity, and swaps through
///      v4's own `PoolSwapTest` router. `test_the_router_is_the_sender` is the one
///      that proves the premise: it grants ONLY the router and the swap succeeds,
///      which cannot happen unless `sender` is the router.
contract MusnadAccessHookIntegrationTest is Test {
    PoolManager internal manager;
    PoolSwapTest internal router;
    PoolModifyLiquidityTest internal liquidityRouter;
    MusnadAccessHook internal hook;
    IntegrationGate internal gate;

    MockConfigurableERC20 internal token0;
    MockConfigurableERC20 internal token1;
    PoolKey internal key;

    address internal holder = address(0xA11CE);
    address internal outsider = address(0xF233);

    /// @dev A pool needs a starting price; 1:1 in Q64.96.
    uint160 internal constant SQRT_PRICE_1_1 = 79228162514264337593543950336;

    function setUp() public {
        manager = new PoolManager(address(this));
        router = new PoolSwapTest(manager);
        liquidityRouter = new PoolModifyLiquidityTest(manager);
        gate = new IntegrationGate();

        // BEFORE_SWAP_FLAG only, matching getHookPermissions(); BaseHook's
        // constructor rejects any other address.
        address hookAddr = address(uint160(Hooks.BEFORE_SWAP_FLAG));
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(IPoolManager(address(manager)), IPoolAccessGate(address(gate)), address(this)),
            hookAddr
        );
        hook = MusnadAccessHook(hookAddr);

        // Currencies must be sorted by address for a valid PoolKey.
        MockConfigurableERC20 a = new MockConfigurableERC20("A", "A", 18);
        MockConfigurableERC20 b = new MockConfigurableERC20("B", "B", 18);
        (token0, token1) = address(a) < address(b) ? (a, b) : (b, a);

        key = PoolKey({
            currency0: Currency.wrap(address(token0)),
            currency1: Currency.wrap(address(token1)),
            fee: 3000,
            tickSpacing: 60,
            hooks: IHooks(hookAddr)
        });
        manager.initialize(key, SQRT_PRICE_1_1);

        _addLiquidity();
    }

    /// @dev Liquidity is added through the liquidity router, which is NOT gated: the
    ///      hook only declares `beforeSwap`, so adding liquidity must work without any
    ///      grant. That is itself worth pinning, below.
    function _addLiquidity() internal {
        token0.mint(address(this), 1_000e18);
        token1.mint(address(this), 1_000e18);
        token0.approve(address(liquidityRouter), type(uint256).max);
        token1.approve(address(liquidityRouter), type(uint256).max);

        liquidityRouter.modifyLiquidity(
            key,
            ModifyLiquidityParams({
                tickLower: -600,
                tickUpper: 600,
                liquidityDelta: 100e18,
                salt: bytes32(0)
            }),
            ""
        );
    }

    function _fund(address who) internal {
        token0.mint(who, 10e18);
        token1.mint(who, 10e18);
        vm.startPrank(who);
        token0.approve(address(router), type(uint256).max);
        token1.approve(address(router), type(uint256).max);
        vm.stopPrank();
    }

    function _swapParams() internal pure returns (SwapParams memory) {
        return SwapParams({
            zeroForOne: true,
            amountSpecified: -1e15, // exact input, small enough not to move price much
            sqrtPriceLimitX96: TickMath.MIN_SQRT_PRICE + 1
        });
    }

    function _swapAs(address who, bytes memory hookData) internal {
        vm.prank(who);
        router.swap(
            key,
            _swapParams(),
            PoolSwapTest.TestSettings({takeClaims: false, settleUsingBurn: false}),
            hookData
        );
    }

    // ───────── the premise ADR-0081 rests on ─────────

    /// @dev THE decisive test. Only the ROUTER is granted; the human calling the
    ///      router is not, and neither is anyone else. The swap succeeds. That can
    ///      only happen if the `sender` the hook sees is the router, which is exactly
    ///      the claim the access model is built on.
    function test_the_router_is_the_sender() public {
        _fund(holder);
        assertFalse(gate.isAllowed(holder), "the human is deliberately NOT granted");

        gate.set(address(router), true);
        _swapAs(holder, "");

        // And the converse: revoke the router and the same swap stops working.
        gate.set(address(router), false);
        vm.expectRevert();
        _swapAs(holder, "");
    }

    /// @dev The practical consequence, and why the router allowlist exists at all: a
    ///      verified HUMAN swapping through an ordinary router is rejected, because
    ///      the router is the settling party and the hook has no idea who is behind
    ///      it. This is not a regression, it is the reason path 2 exists.
    function test_a_verified_human_through_an_unlisted_router_is_rejected() public {
        _fund(holder);
        gate.set(holder, true);

        vm.expectRevert();
        _swapAs(holder, "");
    }

    /// @dev Path 2 end to end through a real swap: allowlist the router, have it pass
    ///      the user in hookData, and a verified human trades while an unverified one
    ///      cannot. This is the configuration a production pool actually runs.
    function test_allowlisted_router_vouching_for_a_verified_user() public {
        _fund(holder);
        _fund(outsider);
        hook.setCompliantRouter(address(router), true);
        gate.set(holder, true);

        // Verified user: the router names them, the swap goes through.
        _swapAs(holder, abi.encode(holder));

        // Unverified user through the same allowlisted router: rejected.
        vm.expectRevert();
        _swapAs(outsider, abi.encode(outsider));
    }

    /// @dev The leak that ADR-0081 closes, exercised against a real swap: a granted
    ///      holder cannot lend their eligibility to someone else by being the one who
    ///      signs the transaction. Here `holder` is granted and sends the transaction,
    ///      but the router is not allowlisted and names the outsider, so it reverts.
    function test_a_granted_signer_cannot_carry_an_unverified_party() public {
        _fund(holder);
        gate.set(holder, true);
        hook.setCompliantRouter(address(router), true);

        // holder signs, but the router vouches for the outsider.
        vm.expectRevert();
        _swapAs(holder, abi.encode(outsider));
    }

    // ───────── the rest of the surface, against a real swap ─────────

    /// @dev A paused hook halts real trading, not just the synthetic entrypoint.
    function test_pause_halts_a_real_swap() public {
        _fund(holder);
        gate.set(address(router), true);
        _swapAs(holder, "");

        hook.pause();
        vm.expectRevert();
        _swapAs(holder, "");

        hook.unpause();
        _swapAs(holder, "");
    }

    /// @dev The hook declares beforeSwap ONLY, so liquidity provision is ungated.
    ///      Worth pinning: if a future change added a liquidity flag, the mined
    ///      address would change and this would be the test that notices the intent.
    function test_adding_liquidity_is_not_gated() public {
        // setUp already added liquidity with nothing granted to anyone.
        assertFalse(gate.isAllowed(address(liquidityRouter)));
        _addLiquidity(); // a second time, still ungated
    }

    /// @dev An allowlisted router that forgets the payload fails as an integration
    ///      error, through a real swap rather than a direct call.
    function test_allowlisted_router_with_no_hookdata_reverts() public {
        _fund(holder);
        hook.setCompliantRouter(address(router), true);
        gate.set(holder, true);

        vm.expectRevert();
        _swapAs(holder, "");
    }
}
