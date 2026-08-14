// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ILightweightVerifier} from "./interfaces/ILightweightVerifier.sol";
import {IIdentityRegistry} from "./interfaces/IIdentityRegistry.sol";
import {IRevocationRegistry} from "./interfaces/IRevocationRegistry.sol";

/// @title LightweightVerifier
/// @notice Single-call composite check used by on-chain consumers (Uniswap v4
///         hooks, AA validators) to gate behavior on credential validity
///         without verifying ML-DSA on-chain.
/// @dev    Stateless, no owner/admin, and holds no funds BY DESIGN (ADR-0072):
///         it is a pure view over the two registries with immutable references,
///         so it intentionally has no rescue path (adding an admin here would be
///         a needless trust-minimization regression). It has no `receive`/
///         `payable`/`fallback`, so it cannot accept ETH; ERC-20 sent here in
///         error is not recoverable and callers must not treat it as an address
///         that holds value.
contract LightweightVerifier is ILightweightVerifier {
    /// @notice The IdentityRegistry proxy this verifier reads issuer status from.
    ///         Immutable: this contract is not upgradeable, so repointing it means a
    ///         redeploy and every consumer updating the address it calls.
    IIdentityRegistry public immutable identityRegistry;

    /// @notice The RevocationRegistry proxy this verifier reads revocation and root
    ///         state from. Immutable for the same reason.
    IRevocationRegistry public immutable revocationRegistry;

    constructor(address identityRegistryAddress, address revocationRegistryAddress) {
        identityRegistry = IIdentityRegistry(identityRegistryAddress);
        revocationRegistry = IRevocationRegistry(revocationRegistryAddress);
    }

    /// @inheritdoc ILightweightVerifier
    function isCredentialValid(
        string calldata did,
        bytes32 cid,
        bytes32 root,
        uint256 freshnessWindowSec
    ) external view returns (bool) {
        if (!identityRegistry.isActive(did)) return false;
        if (revocationRegistry.isRevoked(did, cid)) return false;
        if (!revocationRegistry.isRootRecent(did, root, freshnessWindowSec)) return false;
        return true;
    }
}
