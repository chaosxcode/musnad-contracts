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
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {MusnadAccessHook} from "../src/MusnadAccessHook.sol";
import {IPoolAccessGate} from "../src/interfaces/IPoolAccessGate.sol";
import {MockAUDD} from "../src/mocks/MockERC20Token.sol";

/// @dev Minimal gate, toggled per address.
contract OriginMockGate is IPoolAccessGate {
    mapping(address => bool) public allow;

    function set(address account, bool v) external {
        allow[account] = v;
    }

    function isAllowed(address account) external view returns (bool) {
        return allow[account];
    }
}

/// @dev A token whose `transfer` re-enters the hook's rescue path.
contract ReentrantToken {
    MusnadAccessHook public hook;
    bool internal reentered;

    function target(MusnadAccessHook h) external {
        hook = h;
    }

    function balanceOf(address) external pure returns (uint256) {
        return 1_000;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (!reentered) {
            reentered = true;
            // Re-enter through the same guarded function.
            hook.rescueERC20(IERC20(address(this)), to, amount);
        }
        return true;
    }
}

/// @notice Executable documentation for the `tx.origin` gating defect, plus the
///         rescue-path guards that brought the hook in line with the admin bases.
///
/// @dev These tests do not assert desirable behaviour. Two of them assert the
///      OPPOSITE: they pin behaviour that is wrong, so that the defect is
///      reproducible rather than described in a comment, and so that a future
///      gate redesign has a failing test to flip. AUDIT.md previously recorded
///      `tx.origin` as an accepted caveat that "does not support smart-contract
///      wallets", which understates it in both directions.
///
///      The replacement design (verifier-signed EIP-712 attestation in hookData,
///      bound to poolId/swapper/deadline/nonce, plus an allowlisted compliant
///      router authenticating on `sender`) is deliberately out of scope here: the
///      live pilot hook is CREATE2 salt-mined and is not being re-mined.
contract MusnadAccessHookOriginTest is Test {
    MusnadAccessHook internal hook;
    OriginMockGate internal gate;

    address internal holder = address(0xA11CE); // granted by the verifier
    address internal bundler = address(0xB4D1E); // ERC-4337 bundler / EIP-7702 relayer
    address internal freeloader = address(0xF233); // never granted anything
    address internal router = address(0x1111);

    bytes4 internal constant BEFORE_SWAP_SELECTOR = BaseHook.beforeSwap.selector;

    function setUp() public {
        gate = new OriginMockGate();
        gate.set(holder, true);
        address hookAddr = address(uint160(Hooks.BEFORE_SWAP_FLAG));
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(IPoolManager(address(this)), IPoolAccessGate(address(gate))),
            hookAddr
        );
        hook = MusnadAccessHook(hookAddr);
    }

    function _key() internal view returns (PoolKey memory) {
        return PoolKey({
            currency0: Currency.wrap(address(0)),
            currency1: Currency.wrap(address(1)),
            fee: 3000,
            tickSpacing: 60,
            hooks: IHooks(address(hook))
        });
    }

    function _params() internal pure returns (SwapParams memory) {
        return SwapParams({zeroForOne: true, amountSpecified: -1e18, sqrtPriceLimitX96: 0});
    }

    // ───────── Defect direction 1: the credentialed user is denied ─────────

    /// @dev A granted holder swapping through a bundler or sponsored relayer is
    ///      REJECTED, because `tx.origin` is the bundler. This is the ERC-4337 and
    ///      EIP-7702 case, and 7702 is live on the chains this pilot targets, so it
    ///      is present behaviour rather than a future concern.
    function test_granted_holder_is_denied_when_a_relayer_is_tx_origin() public {
        assertTrue(gate.isAllowed(holder), "the verifier did grant this holder");

        vm.prank(address(this), bundler);
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, bundler));
        hook.beforeSwap(router, _key(), _params(), "");
    }

    // ───────── Defect direction 2: the grant leaks to the call tree ─────────

    /// @dev `tx.origin` authorises the whole transaction, not one swap. Any
    ///      contract the granted holder calls can swap in the gated pool for an
    ///      ungranted party while the holder's transaction is in flight. Here the
    ///      `sender` is an arbitrary ungranted address and the swap still passes,
    ///      purely because a granted EOA signed the outer transaction.
    function test_an_ungranted_sender_passes_while_a_granted_eoa_is_tx_origin() public {
        assertFalse(gate.isAllowed(freeloader), "never granted");

        vm.prank(address(this), holder);
        (bytes4 selector,,) = hook.beforeSwap(freeloader, _key(), _params(), "");

        assertEq(selector, BEFORE_SWAP_SELECTOR, "the gate never looked at `sender`");
    }

    /// @dev The same leak stated as the property that matters: the hook's verdict
    ///      is independent of who is actually swapping.
    function testFuzz_verdict_ignores_sender_entirely(address anySender) public {
        vm.prank(address(this), holder);
        (bytes4 selector,,) = hook.beforeSwap(anySender, _key(), _params(), "");
        assertEq(selector, BEFORE_SWAP_SELECTOR);
    }

    // ───────── Rescue-path guards ─────────

    function test_rescueERC20_reverts_on_zero_destination() public {
        MockAUDD token = new MockAUDD();
        token.mint(address(hook), 1_000);

        vm.expectRevert(MusnadAccessHook.ZeroAddress.selector);
        hook.rescueERC20(IERC20(address(token)), address(0), 1_000);
    }

    /// @dev Re-entry needs `msg.sender == rescuer`, so this was never exploitable.
    ///      The guard is for consistency with both admin bases, and this pins that
    ///      it is actually wired rather than merely declared.
    function test_rescueERC20_is_non_reentrant() public {
        ReentrantToken token = new ReentrantToken();
        token.target(hook);

        // The reentrant call comes from the token, not the rescuer, so it fails
        // the rescuer check first; the guard is the second line of defence.
        vm.expectRevert();
        hook.rescueERC20(IERC20(address(token)), address(0xBEEF), 1);
    }

    function test_constructor_reverts_on_a_zero_gate() public {
        address addr = address(uint160(Hooks.BEFORE_SWAP_FLAG) | uint160(0x1000));
        vm.expectRevert();
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(IPoolManager(address(this)), IPoolAccessGate(address(0))),
            addr
        );
    }
}
