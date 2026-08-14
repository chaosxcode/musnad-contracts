// SPDX-License-Identifier: MIT
pragma solidity 0.8.26; // uniswap-hooks BaseHook requires ^0.8.26

import {BaseHook} from "@openzeppelin/uniswap-hooks/src/base/BaseHook.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {SwapParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {BeforeSwapDelta, BeforeSwapDeltaLibrary} from "@uniswap/v4-core/src/types/BeforeSwapDelta.sol";
import {MusnadAdmin} from "./base/MusnadAdmin.sol";
import {IPoolAccessGate} from "./interfaces/IPoolAccessGate.sol";

/// @title MusnadAccessHook
/// @notice A Uniswap v4 `beforeSwap` hook that permits a swap only when the party
///         settling it is an allowed address in an [IPoolAccessGate] (a verified,
///         non-sanctioned passport-backed holder who proved control of that EVM
///         address). Any other swap reverts.
/// @dev    Specification: the UniswapV4 credential-gated pool ADR, and ADR-0081 for
///         the identity model below.
///
///         WHAT THIS REPLACED, and why the replacement is not the one that was
///         planned. The pilot gated on `tx.origin`, which failed both ways: it
///         DENIED credentialed users under ERC-4337 and EIP-7702 (where `tx.origin`
///         is the bundler or relayer), and it GRANTED for the whole call tree, so any
///         contract a granted holder called could swap here for an ungranted third
///         party. ADR-0077 recorded the fix as a verifier-signed EIP-712 attestation
///         in `hookData` bound to (poolId, swapper, deadline, nonce).
///
///         That design does not work, and it is worth saying why rather than quietly
///         shipping something else. `beforeSwap` cannot observe who RECEIVES a swap.
///         A signed attestation naming a swapper proves that party was verified and
///         authorised something; it does not stop a different party from being the
///         one whose balance actually moves. It is bearer paper in public calldata.
///         It would also have put the verifier's signing key on the hot path of every
///         swap, and required nonce writes, making the gate stateful for no gain.
///
///         What `beforeSwap` CAN observe is `sender`: the account that called
///         `PoolManager.swap`, and therefore the account that takes and settles the
///         deltas. Identity has to come from there. So:
///
///           1. `gate.isAllowed(sender)`. The settling party is itself verified. This
///              covers an EOA, and covers ERC-4337 / EIP-7702 accounts swapping
///              through their own execution, because nothing here reads `tx.origin`.
///           2. `sender` is an allowlisted compliant router AND the `user` it reports
///              in `hookData` is verified. Routers cannot be authenticated by the
///              protocol, so this is explicit, governed trust: an allowlisted router
///              is trusted to report its caller truthfully and to have authenticated
///              them. Add only routers under our control or reviewed for that.
///
///         Anything else reverts, which is the fix to the false positive: a contract a
///         granted holder happens to call is neither verified itself nor an allowlisted
///         router, so it cannot ride along on that holder's transaction.
///
///         WHICH PATH ACTUALLY FIRES. Case 2 is the normal one for anybody using a
///         router, because the router settles and the hook cannot see behind it: a
///         verified human swapping through an un-allowlisted router IS refused, and
///         `MusnadAccessHookIntegration.t.sol` shows that against a real swap. Case 1
///         is for accounts that settle for themselves. A pool therefore needs a router
///         that authenticates its caller and passes them in `hookData`; without one,
///         retail cannot trade here at all.
///
///         Pause is a real kill switch here, not an administrative one. A paused hook
///         reverts EVERY swap, compliant or not, which for a regulated pool is the
///         correct break-glass: halting trading is the safe direction.
///
///         `onlyPoolManager` is enforced by `BaseHook`'s external `beforeSwap` wrapper
///         (the Cork Protocol lesson). The deployed address must carry the
///         `BEFORE_SWAP_FLAG` bit, which `BaseHook`'s constructor validates, so the
///         hook is deployed at a CREATE2-mined salt.
contract MusnadAccessHook is BaseHook, MusnadAdmin {
    /// @notice Role permitted to add and remove compliant routers. Separate from
    ///         DEFAULT_ADMIN so the operational act of allowlisting a router does not
    ///         require the key that can also rescue funds and manage roles.
    bytes32 public constant ROUTER_ADMIN_ROLE = keccak256("ROUTER_ADMIN_ROLE");

    /// @notice The access gate consulted on every swap.
    IPoolAccessGate public immutable gate;

    /// @notice Routers trusted to report their caller truthfully in `hookData`.
    /// @dev The protocol cannot verify this claim, so entries here are trust
    ///      decisions. A malicious or buggy entry can admit any address to the pool.
    mapping(address => bool) public isCompliantRouter;

    /// @notice Thrown (reverting the swap) when the settling party is not allowed and
    ///         no allowlisted router vouched for a verified user.
    error NotAllowed(address account);
    /// @notice Thrown when an allowlisted router supplied no `hookData`, so there is
    ///         no user to check. Distinct from [NotAllowed] because it is an
    ///         integration error in the router, not a compliance decision.
    error MissingSwapperData();

    /// @notice Emitted when a router is added to or removed from the allowlist.
    /// @param router The router address, indexed.
    /// @param allowed True when added, false when removed.
    event CompliantRouterSet(address indexed router, bool allowed);

    /// @notice Deploy the hook against a pool manager and an access gate.
    /// @dev Both `gate` and the admin are effectively permanent: `gate` is immutable,
    ///      and the address of this contract encodes its hook permissions, so any
    ///      change means re-mining a CREATE2 salt and re-pointing the pool.
    /// @param _poolManager The v4 PoolManager this hook serves.
    /// @param _gate The access gate. Must be non-zero (`ZeroAddress`).
    /// @param admin Receives DEFAULT_ADMIN, PAUSER and ROUTER_ADMIN. Should be the ops
    ///        multisig in production (ADR-0072), not a deployer EOA.
    constructor(IPoolManager _poolManager, IPoolAccessGate _gate, address admin)
        BaseHook(_poolManager)
    {
        if (address(_gate) == address(0)) revert ZeroAddress();
        if (admin == address(0)) revert ZeroAddress();
        gate = _gate;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(ROUTER_ADMIN_ROLE, admin);
    }

    /// @notice Add or remove a router from the compliant-router allowlist.
    /// @dev ROUTER_ADMIN_ROLE. Deliberately NOT paused-gated: removing a router that
    ///      is misbehaving is an incident response, and pausing the hook already stops
    ///      all trading, so the two should not be able to block each other.
    /// @param router The router to allowlist or remove. Must be non-zero.
    /// @param allowed True to trust it, false to stop trusting it. Removal takes
    ///        effect on the next swap; nothing is retroactive.
    function setCompliantRouter(address router, bool allowed)
        external
        onlyRole(ROUTER_ADMIN_ROLE)
    {
        if (router == address(0)) revert ZeroAddress();
        isCompliantRouter[router] = allowed;
        emit CompliantRouterSet(router, allowed);
    }

    /// @inheritdoc BaseHook
    function getHookPermissions() public pure override returns (Hooks.Permissions memory) {
        return Hooks.Permissions({
            beforeInitialize: false,
            afterInitialize: false,
            beforeAddLiquidity: false,
            afterAddLiquidity: false,
            beforeRemoveLiquidity: false,
            afterRemoveLiquidity: false,
            beforeSwap: true,
            afterSwap: false,
            beforeDonate: false,
            afterDonate: false,
            beforeSwapReturnDelta: false,
            afterSwapReturnDelta: false,
            afterAddLiquidityReturnDelta: false,
            afterRemoveLiquidityReturnDelta: false
        });
    }

    /// @dev Reverts the swap unless the settling party is allowed, either directly or
    ///      through an allowlisted router that names a verified user. Returns a zero
    ///      BeforeSwapDelta and zero fee override: this hook only gates, it does not
    ///      alter pricing.
    ///
    ///      Stays `view`. The gate is on-chain state already, so there is nothing to
    ///      consume and no nonce to burn, which is what keeps this inside the gas
    ///      budget an on-chain consumer can afford.
    function _beforeSwap(
        address sender,
        PoolKey calldata,
        SwapParams calldata,
        bytes calldata hookData
    ) internal view override returns (bytes4, BeforeSwapDelta, uint24) {
        _authorize(sender, hookData);
        return (BaseHook.beforeSwap.selector, BeforeSwapDeltaLibrary.ZERO_DELTA, 0);
    }

    /// @dev The whole access decision, factored out so it can be exercised directly.
    /// @param sender The account that called `PoolManager.swap` and will settle the
    ///        deltas. This, and never `tx.origin`, is the identity anchor.
    /// @param hookData When `sender` is an allowlisted router, an abi-encoded `address`
    ///        naming the user it is acting for. Ignored otherwise, so a verified
    ///        swapper is never blocked by junk in this field.
    function _authorize(address sender, bytes calldata hookData) private view {
        // Break-glass first: a paused hook halts the pool for everyone.
        _requireNotPaused();

        // Path 1: the settling party is itself verified.
        if (gate.isAllowed(sender)) return;

        // Path 2: an allowlisted router vouching for a verified user.
        if (isCompliantRouter[sender]) {
            // Exactly one word. A shorter payload is a router integration error, and a
            // longer one means the router is encoding something this hook does not
            // understand; both are rejected rather than decoded optimistically.
            if (hookData.length != 32) revert MissingSwapperData();
            address user = abi.decode(hookData, (address));
            if (gate.isAllowed(user)) return;
            revert NotAllowed(user);
        }

        revert NotAllowed(sender);
    }
}
