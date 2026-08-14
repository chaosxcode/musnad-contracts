// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ILightweightVerifier
/// @notice Convenience read-only contract for on-chain consumers (Uniswap v4
///         hooks, AA validators, compliance gates) to check
///         `(isActive ∧ ¬isRevoked ∧ rootRecent)` without verifying ML-DSA
///         on-chain (which is gas-prohibitive in v1; see ADR-0004).
/// @dev Specification: code/smart-contracts/README.md §6.
interface ILightweightVerifier {
    /// @notice Returns true iff:
    ///   - the issuer DID is registered AND active,
    ///   - the credential ID has NOT been revoked,
    ///   - the supplied root was the current root within the freshness window.
    ///
    /// Intended to fit within the ≤ 50,000 gas budget for on-chain consumers.
    /// @dev Cost is NOT constant: the root check walks back through the issuer's
    ///      epochs, so a large `freshnessWindowSec` can push this well past the
    ///      budget above. A consumer forwarding an untrusted window should bound it.
    /// @param did The issuer DID.
    /// @param cid The credential id.
    /// @param root The credential's anchored batch root, not its per-credential root.
    /// @param freshnessWindowSec How far back, in seconds, the root may have been
    ///        current. Bounded in practice by a 100-epoch scan limit.
    /// @return True only if all three conditions hold. False is returned for an
    ///         unknown issuer as well as a failing one, so it does not distinguish
    ///         "invalid" from "unknown".
    function isCredentialValid(
        string calldata did,
        bytes32 cid,
        bytes32 root,
        uint256 freshnessWindowSec
    ) external view returns (bool);
}
