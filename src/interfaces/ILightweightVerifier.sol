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
    function isCredentialValid(
        string calldata did,
        bytes32 cid,
        bytes32 root,
        uint256 freshnessWindowSec
    ) external view returns (bool);
}
