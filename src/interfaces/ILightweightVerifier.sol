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
    /// GAS: this is NOT a ≤ 50,000 gas call, which earlier revisions of this
    /// comment claimed. The dominant term is `RevocationRegistry.isRootRecent`,
    /// which walks back up to MAX_RECENT_SCAN (100) epochs reading a two-slot
    /// RootRecord, so roughly 100 x 2 cold SLOADs, about 420,000 gas, plus the
    /// rest of the composite check. The cheap path (a root in the newest epoch,
    /// or a window that exits on the first record) is the common case and costs
    /// a few thousand, but an on-chain consumer sizing a stipend must budget for
    /// the worst case, which a caller can reach by passing a large `windowSec`.
    /// A bounded variant that lets the caller cap the scan is tracked; until it
    /// exists, do not call this from a context with a fixed low gas stipend.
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
