// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26; // matches MusnadAccessHook / uniswap-hooks BaseHook

import {Test} from "forge-std/Test.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {IHooks} from "@uniswap/v4-core/src/interfaces/IHooks.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";
import {SwapParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {BaseHook} from "@openzeppelin/uniswap-hooks/src/base/BaseHook.sol";

import {MusnadAccessHook} from "../src/MusnadAccessHook.sol";
import {IPoolAccessGate} from "../src/interfaces/IPoolAccessGate.sol";
import {MockAUDD} from "../src/mocks/MockERC20Token.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

// NOTE: PoolAccessRegistry is deliberately NOT imported here. It is pinned to an
// exact `0.8.24` (Musnad core), which cannot share a compilation unit with the
// `^0.8.26` BaseHook. The registry is covered by test/PoolAccessRegistry.t.sol,
// and the MockGate cases below fully exercise the hook's gate contract. The
// hook + registry + live swap are validated together at Base Sepolia deploy time.

/// @dev A trivial gate whose verdicts the test toggles per address.
contract MockGate is IPoolAccessGate {
    mapping(address => bool) public allow;

    function set(address account, bool v) external {
        allow[account] = v;
    }

    function isAllowed(address account) external view returns (bool) {
        return allow[account];
    }
}

/// @notice Unit tests for the credential-gated `beforeSwap` hook.
/// @dev    We do not stand up a full PoolManager + swap here: the hook's only
///         job is to consult the gate on `tx.origin` and revert otherwise. We
///         deploy the hook (via `deployCodeTo`) at an address carrying exactly
///         the BEFORE_SWAP flag (BaseHook's constructor validates this), set its
///         PoolManager to this test contract, and call the `onlyPoolManager`
///         `beforeSwap` entrypoint directly while varying `tx.origin` with
///         `vm.prank(poolManager, origin)`. Whole-swap coverage comes from the
///         Base Sepolia deploy verification (a router-driven swap).
contract MusnadAccessHookTest is Test {
    MusnadAccessHook internal hook;
    MockGate internal gate;

    address internal allowed = address(0xA11CE);
    address internal blocked = address(0xBAD);
    address internal router = address(0x1111); // stands in for PoolSwapTest / Universal Router

    // BaseHook's external wrapper returns its own selector on success.
    bytes4 internal constant BEFORE_SWAP_SELECTOR = BaseHook.beforeSwap.selector;

    function setUp() public {
        gate = new MockGate();
        gate.set(allowed, true);
        // The hook address must carry ONLY the BEFORE_SWAP flag (bit 7), which
        // is what getHookPermissions() declares; BaseHook's constructor rejects
        // any mismatch. address(0x...0080) satisfies that.
        address hookAddr = address(uint160(Hooks.BEFORE_SWAP_FLAG));
        // PoolManager = address(this) so we can call the onlyPoolManager entry.
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(IPoolManager(address(this)), IPoolAccessGate(address(gate))),
            hookAddr
        );
        hook = MusnadAccessHook(hookAddr);
    }

    function _emptyKey() internal view returns (PoolKey memory) {
        return PoolKey({
            currency0: Currency.wrap(address(0)),
            currency1: Currency.wrap(address(1)),
            fee: 3000,
            tickSpacing: 60,
            hooks: IHooks(address(hook))
        });
    }

    function _emptyParams() internal pure returns (SwapParams memory) {
        return SwapParams({zeroForOne: true, amountSpecified: -1e18, sqrtPriceLimitX96: 0});
    }

    function test_constructor_wires_the_gate() public view {
        assertEq(address(hook.gate()), address(gate));
    }

    function test_permissions_are_beforeSwap_only() public view {
        Hooks.Permissions memory p = hook.getHookPermissions();
        assertTrue(p.beforeSwap);
        assertFalse(p.afterSwap);
        assertFalse(p.beforeInitialize);
        assertFalse(p.beforeAddLiquidity);
        assertFalse(p.beforeSwapReturnDelta);
    }

    function test_beforeSwap_allows_a_granted_origin() public {
        // msg.sender = address(this) (== poolManager, satisfies onlyPoolManager),
        // tx.origin = the allowed EOA.
        vm.prank(address(this), allowed);
        (bytes4 selector,,) = hook.beforeSwap(router, _emptyKey(), _emptyParams(), "");
        assertEq(selector, BEFORE_SWAP_SELECTOR);
    }

    function test_beforeSwap_reverts_for_an_ungranted_origin() public {
        vm.prank(address(this), blocked);
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, blocked));
        hook.beforeSwap(router, _emptyKey(), _emptyParams(), "");
    }

    function test_beforeSwap_reverts_when_not_called_by_pool_manager() public {
        // A non-PoolManager caller must be rejected regardless of gate state.
        vm.prank(address(0xC0FFEE), allowed);
        vm.expectRevert();
        hook.beforeSwap(router, _emptyKey(), _emptyParams(), "");
    }

    function test_gate_verdict_is_read_live_per_swap() public {
        // Revoking access between swaps flips the outcome (no caching).
        vm.prank(address(this), allowed);
        hook.beforeSwap(router, _emptyKey(), _emptyParams(), "");

        gate.set(allowed, false);
        vm.prank(address(this), allowed);
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, allowed));
        hook.beforeSwap(router, _emptyKey(), _emptyParams(), "");
    }

    function test_rescueERC20_by_rescuer_only() public {
        // deployCodeTo runs the constructor with this test contract as deployer,
        // so it is the rescuer.
        assertEq(hook.rescuer(), address(this));

        MockAUDD token = new MockAUDD();
        token.mint(address(hook), 1_000);

        // A non-rescuer cannot pull tokens out.
        vm.prank(blocked);
        vm.expectRevert(MusnadAccessHook.NotRescuer.selector);
        hook.rescueERC20(IERC20(address(token)), allowed, 1_000);

        // The rescuer recovers the misdirected tokens.
        hook.rescueERC20(IERC20(address(token)), allowed, 1_000);
        assertEq(token.balanceOf(allowed), 1_000);
        assertEq(token.balanceOf(address(hook)), 0);
    }
}
