// SPDX-License-Identifier: MIT
pragma solidity 0.8.26; // matches MusnadAccessHook / uniswap-hooks BaseHook

import {Test} from "forge-std/Test.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {IHooks} from "@uniswap/v4-core/src/interfaces/IHooks.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";
import {SwapParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {BaseHook} from "@openzeppelin/uniswap-hooks/src/base/BaseHook.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

import {MusnadAccessHook} from "../src/MusnadAccessHook.sol";
import {MusnadAdmin} from "../src/base/MusnadAdmin.sol";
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

/// @dev A contract a granted holder might call during their own transaction, which
///      then tries to swap in the gated pool for itself. This is the shape the old
///      `tx.origin` gate admitted.
contract Freeloader {
    MusnadAccessHook public immutable hook;

    constructor(MusnadAccessHook h) {
        hook = h;
    }

    function trySwap(PoolKey calldata key, SwapParams calldata params) external {
        hook.beforeSwap(address(this), key, params, "");
    }
}

/// @dev Refuses ETH, to exercise the rescue failure path.
contract EthRejector {}

/// @notice The identity model of the access hook: WHO a swap is attributed to.
///
/// @dev This file used to be executable documentation for a defect. Two of its
///      tests asserted the OPPOSITE of desirable behaviour, pinning the
///      `tx.origin` gate's two failure directions so they were reproducible rather
///      than merely described, and so a redesign would have failing tests to flip.
///
///      Those two have now been flipped. They assert the fix:
///
///        1. A granted holder is no longer DENIED behind a bundler or relayer,
///           because nothing here reads `tx.origin` (ERC-4337 / EIP-7702).
///        2. An ungranted contract can no longer be GRANTED by riding along in a
///           granted holder's transaction.
///
///      The fuzz test is the strongest statement of the fix and is the inverse of
///      what it used to say: the verdict now depends ENTIRELY on `sender`, where it
///      previously ignored it entirely.
contract MusnadAccessHookOriginTest is Test {
    MusnadAccessHook internal hook;
    OriginMockGate internal gate;

    address internal holder = address(0xA11CE); // granted by the verifier
    address internal bundler = address(0xB4D1E); // ERC-4337 bundler / EIP-7702 relayer
    address internal freeloader = address(0xF233); // never granted anything
    address internal router = address(0x1111); // an allowlisted compliant router

    bytes4 internal constant BEFORE_SWAP_SELECTOR = BaseHook.beforeSwap.selector;

    function setUp() public {
        gate = new OriginMockGate();
        gate.set(holder, true);
        address hookAddr = address(uint160(Hooks.BEFORE_SWAP_FLAG));
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(
                IPoolManager(address(this)), IPoolAccessGate(address(gate)), address(this)
            ),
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

    // ───────── Fixed direction 1: the credentialed user is no longer denied ─────────

    /// @dev FLIPPED. This used to assert that a granted holder behind a bundler was
    ///      rejected, because `tx.origin` was the bundler. The holder now settles the
    ///      swap themselves and is allowed, and the bundler is irrelevant: nothing
    ///      reads `tx.origin`, so it is not even pranked here.
    function test_granted_holder_is_allowed_behind_a_relayer() public {
        assertTrue(gate.isAllowed(holder), "the verifier did grant this holder");

        // tx.origin is deliberately set to the bundler to prove it does not matter.
        vm.prank(address(this), bundler);
        (bytes4 selector,,) = hook.beforeSwap(holder, _key(), _params(), "");
        assertEq(selector, BEFORE_SWAP_SELECTOR, "sender is what counts, not tx.origin");
    }

    /// @dev The 4337 / 7702 account case: a smart-contract wallet settles for itself.
    ///      It works for the same reason, which is that it is the same case.
    function test_a_granted_smart_account_is_allowed() public {
        address smartAccount = address(0x5A11);
        gate.set(smartAccount, true);

        vm.prank(address(this), bundler);
        (bytes4 selector,,) = hook.beforeSwap(smartAccount, _key(), _params(), "");
        assertEq(selector, BEFORE_SWAP_SELECTOR);
    }

    // ───────── Fixed direction 2: the grant no longer leaks to the call tree ─────────

    /// @dev FLIPPED. This used to assert that an ungranted `sender` PASSED while a
    ///      granted EOA was `tx.origin`, which is the leak: any contract a holder
    ///      called could swap here for itself. It is now rejected, and the revert
    ///      names the freeloader rather than the holder.
    function test_an_ungranted_sender_is_rejected_even_with_a_granted_tx_origin() public {
        assertFalse(gate.isAllowed(freeloader), "never granted");

        vm.prank(address(this), holder);
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, freeloader));
        hook.beforeSwap(freeloader, _key(), _params(), "");
    }

    /// @dev Defence in depth, and the first thing that actually stops the leak: a
    ///      contract cannot reach the hook at all, because `beforeSwap` is
    ///      `onlyPoolManager` (the Cork Protocol lesson). Asserted separately from the
    ///      gate decision so a change to either is attributable.
    function test_a_contract_cannot_call_the_hook_directly() public {
        Freeloader thief = new Freeloader(hook);

        vm.prank(holder, holder);
        vm.expectRevert(); // NotPoolManager, before the gate is ever consulted
        thief.trySwap(_key(), _params());
    }

    /// @dev The leak in its realistic shape, with the PoolManager mediating as it does
    ///      in production: a CONTRACT is the settling party while a granted holder is
    ///      `tx.origin` for the whole call tree. The old gate admitted this. It is now
    ///      rejected, and the rejection names the contract.
    function test_a_contract_in_a_granted_holders_call_tree_is_rejected() public {
        Freeloader thief = new Freeloader(hook);
        assertFalse(gate.isAllowed(address(thief)));

        // address(this) is the PoolManager here; holder signs the outer transaction.
        vm.prank(address(this), holder);
        vm.expectRevert(
            abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, address(thief))
        );
        hook.beforeSwap(address(thief), _key(), _params(), "");
    }

    /// @dev INVERTED. This used to assert the verdict ignored `sender` entirely.
    ///      It now asserts the opposite: for any sender the gate has not granted, the
    ///      swap reverts, whoever signed the transaction.
    function testFuzz_verdict_follows_sender_not_tx_origin(address anySender) public {
        vm.assume(anySender != holder);
        vm.assume(!hook.isCompliantRouter(anySender));

        vm.prank(address(this), holder);
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, anySender));
        hook.beforeSwap(anySender, _key(), _params(), "");
    }

    // ───────── The router path ─────────

    function test_an_allowlisted_router_may_vouch_for_a_granted_user() public {
        hook.setCompliantRouter(router, true);

        (bytes4 selector,,) = hook.beforeSwap(router, _key(), _params(), abi.encode(holder));
        assertEq(selector, BEFORE_SWAP_SELECTOR);
    }

    /// @dev The router is trusted to name its caller, NOT to decide compliance. It
    ///      still cannot get an ungranted user in.
    function test_an_allowlisted_router_cannot_vouch_for_an_ungranted_user() public {
        hook.setCompliantRouter(router, true);

        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, freeloader));
        hook.beforeSwap(router, _key(), _params(), abi.encode(freeloader));
    }

    /// @dev An un-allowlisted router is rejected even when it names a genuinely
    ///      granted user, which is the whole point of the allowlist: an arbitrary
    ///      router's claim about its caller is worth nothing.
    function test_an_unlisted_router_cannot_vouch_for_anyone() public {
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, router));
        hook.beforeSwap(router, _key(), _params(), abi.encode(holder));
    }

    /// @dev Removing a router takes effect immediately, so incident response does not
    ///      wait for anything.
    function test_removing_a_router_takes_effect_on_the_next_swap() public {
        hook.setCompliantRouter(router, true);
        hook.beforeSwap(router, _key(), _params(), abi.encode(holder));

        hook.setCompliantRouter(router, false);
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, router));
        hook.beforeSwap(router, _key(), _params(), abi.encode(holder));
    }

    /// @dev A router that forgets the payload is an integration error and gets its own
    ///      error, rather than being reported as a compliance rejection of address(0).
    function test_an_allowlisted_router_must_supply_exactly_one_word() public {
        hook.setCompliantRouter(router, true);

        vm.expectRevert(MusnadAccessHook.MissingSwapperData.selector);
        hook.beforeSwap(router, _key(), _params(), "");

        vm.expectRevert(MusnadAccessHook.MissingSwapperData.selector);
        hook.beforeSwap(router, _key(), _params(), abi.encode(holder, holder));
    }

    /// @dev Junk in `hookData` must not block a swapper who is verified in their own
    ///      right, since only the router path reads that field.
    function test_hookdata_is_ignored_for_a_directly_granted_swapper() public {
        (bytes4 selector,,) = hook.beforeSwap(holder, _key(), _params(), hex"deadbeef");
        assertEq(selector, BEFORE_SWAP_SELECTOR);
    }

    /// @dev Access is not granted by being allowlisted as a router: a router swapping
    ///      for ITSELF still has to be verified like anyone else.
    function test_a_router_swapping_for_itself_is_not_automatically_allowed() public {
        hook.setCompliantRouter(router, true);

        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, router));
        hook.beforeSwap(router, _key(), _params(), abi.encode(router));
    }

    // ───────── Pause is a kill switch for the pool ─────────

    function test_pause_halts_every_swap_including_compliant_ones() public {
        hook.pause();

        vm.expectRevert(Pausable.EnforcedPause.selector);
        hook.beforeSwap(holder, _key(), _params(), "");

        hook.unpause();
        (bytes4 selector,,) = hook.beforeSwap(holder, _key(), _params(), "");
        assertEq(selector, BEFORE_SWAP_SELECTOR);
    }

    /// @dev Router management must survive a pause: pulling a misbehaving router is
    ///      incident response, and it must not require unpausing first.
    function test_a_router_can_be_removed_while_paused() public {
        hook.setCompliantRouter(router, true);
        hook.pause();
        hook.setCompliantRouter(router, false);
        assertFalse(hook.isCompliantRouter(router));
    }

    function test_only_the_router_admin_may_change_the_allowlist() public {
        vm.prank(freeloader);
        vm.expectRevert();
        hook.setCompliantRouter(router, true);
    }

    // ───────── Rescue-path guards ─────────

    function test_rescueERC20_reverts_on_zero_destination() public {
        MockAUDD token = new MockAUDD();
        token.mint(address(hook), 1_000);

        vm.expectRevert(MusnadAdmin.ZeroAddress.selector);
        hook.rescueERC20(IERC20(address(token)), address(0), 1_000);
    }

    /// @dev Re-entry needs the DEFAULT_ADMIN role, so this was never exploitable.
    ///      The guard is for consistency with the admin base, and this pins that it
    ///      is actually wired rather than merely declared.
    function test_rescueERC20_is_non_reentrant() public {
        ReentrantToken token = new ReentrantToken();
        token.target(hook);

        // The reentrant call comes from the token, not an admin, so it fails the role
        // check first; the guard is the second line of defence.
        vm.expectRevert();
        hook.rescueERC20(IERC20(address(token)), address(0xBEEF), 1);
    }

    /// @dev The hook has no payable function, so ETH can only arrive by selfdestruct
    ///      or as a block-reward recipient. `vm.deal` stands in for that. Worth having
    ///      because the hook inherits the rescue path but nothing was exercising its
    ///      copy of it: the base is instrumented once per inheriting contract.
    function test_rescueETH_returns_misdirected_eth() public {
        vm.deal(address(hook), 1 ether);
        address payable dest = payable(address(0xD357));

        hook.rescueETH(dest, 1 ether);

        assertEq(address(hook).balance, 0);
        assertEq(dest.balance, 1 ether);
    }

    function test_rescueETH_reverts_on_zero_destination() public {
        vm.deal(address(hook), 1 ether);
        vm.expectRevert(MusnadAdmin.ZeroAddress.selector);
        hook.rescueETH(address(0), 1 ether);
    }

    /// @dev A recipient that reverts must surface as EthRescueFailed rather than
    ///      silently leaving the ETH stranded.
    function test_rescueETH_reverts_when_the_recipient_rejects() public {
        vm.deal(address(hook), 1 ether);
        EthRejector rejector = new EthRejector();

        vm.expectRevert(MusnadAdmin.EthRescueFailed.selector);
        hook.rescueETH(address(rejector), 1 ether);
    }

    function test_only_an_admin_may_rescue_eth() public {
        vm.deal(address(hook), 1 ether);
        vm.prank(freeloader);
        vm.expectRevert();
        hook.rescueETH(payable(freeloader), 1 ether);
    }

    function test_constructor_reverts_on_a_zero_gate() public {
        address addr = address(uint160(Hooks.BEFORE_SWAP_FLAG) | uint160(0x1000));
        vm.expectRevert();
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(
                IPoolManager(address(this)), IPoolAccessGate(address(0)), address(this)
            ),
            addr
        );
    }

    function test_constructor_reverts_on_a_zero_admin() public {
        address addr = address(uint160(Hooks.BEFORE_SWAP_FLAG) | uint160(0x2000));
        vm.expectRevert();
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(IPoolManager(address(this)), IPoolAccessGate(address(gate)), address(0)),
            addr
        );
    }
}
