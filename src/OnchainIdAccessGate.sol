// SPDX-License-Identifier: MIT
pragma solidity 0.8.26; // pool-side contract; co-compiles with MusnadAccessHook

import {IPoolAccessGate} from "./interfaces/IPoolAccessGate.sol";

/// @notice The subset of the ERC-3643 `IIdentityRegistry` this gate consumes.
/// @dev    `isVerified` is the canonical turnkey check: it resolves the caller's
///         ONCHAINID via the registry storage, then for every required claim topic
///         confirms a valid, non-revoked claim from a trusted `ClaimIssuer`
///         (see EIP-3643). We declare only the one method so this contract stays
///         decoupled from the ERC-3643 package layout; the real registry is wired
///         in by address at deploy time.
/// @title IERC3643IdentityRegistry
/// @notice The one method of the ERC-3643 IdentityRegistry this gate needs, declared
///         locally so the contract does not depend on that package's layout.
interface IERC3643IdentityRegistry {
    /// @notice Whether the address holds a valid ONCHAINID with the required claims.
    /// @param userAddress The address to check.
    /// @return True if the ERC-3643 registry considers the address verified.
    function isVerified(address userAddress) external view returns (bool);
}

/// @title OnchainIdAccessGate
/// @notice ONCHAINID / ERC-3643 implementation of [IPoolAccessGate]: a swapper is
///         allowed iff the ERC-3643 IdentityRegistry says their address `isVerified`.
///         In the Musnad pilot the sole required claim topic is
///         "verified, non-sanctioned passport-backed human", signed by the Musnad
///         verifier acting as a registered ClaimIssuer. This is the OZ/Tokeny
///         standards-faithful gate; `PoolAccessRegistry` is the simple fallback
///         behind the same interface.
/// @dev    Specification: the UniswapV4 credential-gated pool ADR. `isAllowed` is a
///         cheap view (the registry does the claim iteration in a `view`); the hook
///         calls it inside `beforeSwap`. It never reverts (returns false instead).
///         Stateless, no owner/admin, holds no funds BY DESIGN (ADR-0072): a pure
///         view over the ERC-3643 registry with an immutable reference, so it has
///         no rescue path on purpose (an admin here would be a needless trust
///         regression). No `receive`/`payable`/`fallback`; ERC-20 sent here in
///         error is not recoverable.
contract OnchainIdAccessGate is IPoolAccessGate {
    /// @notice The ERC-3643 IdentityRegistry this gate delegates verification to.
    IERC3643IdentityRegistry public immutable identityRegistry;

    error ZeroRegistry();

    constructor(IERC3643IdentityRegistry _identityRegistry) {
        if (address(_identityRegistry) == address(0)) revert ZeroRegistry();
        identityRegistry = _identityRegistry;
    }

    /// @inheritdoc IPoolAccessGate
    function isAllowed(address account) external view returns (bool) {
        // Defensive: treat any registry revert as "not allowed" so the hook's
        // beforeSwap can never be bricked by a misconfigured registry.
        try identityRegistry.isVerified(account) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }
}
