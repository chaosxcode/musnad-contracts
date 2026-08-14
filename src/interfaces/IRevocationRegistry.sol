// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IRevocationRegistry
/// @notice Per-issuer current Merkle root + per-credential revocation flag.
///         Issuers (their registered chain operator address) write here every
///         time they sign and anchor a new credential.
/// @dev Specification: code/smart-contracts/README.md §5.
///
///      Authority here is NOT role-based. Both writes are authenticated against
///      the `chainOperator` recorded for the DID in IdentityRegistry, so the
///      issuer's hot key writes and the registry's admin roles govern only
///      upgrade, pause and rescue.
///
///      The two writes are deliberately gated differently, and the difference is
///      the point rather than an oversight:
///
///      | write        | issuer must be active | blocked while paused |
///      |--------------|-----------------------|----------------------|
///      | [updateRoot] | yes                   | yes                  |
///      | [revoke]     | no                    | no                   |
///
///      Revoking a compromised credential must remain possible during an incident,
///      including after the issuer has been deactivated and while the contract is
///      paused. Advancing the root is ordinary operation and is stopped by either.
interface IRevocationRegistry {
    // ───────────── Events ─────────────

    /// @notice Emitted when an issuer anchors a new Merkle root, one epoch per call.
    /// @param didIndex The DID, indexed. Solidity stores an indexed dynamic string as
    ///        `keccak256(utf8(did))`, so this topic is a hash rather than readable text.
    ///        Holder-side anchor verification matches on exactly that.
    /// @param did The DID again, unindexed, so the readable value is in the log data.
    /// @param root The Merkle root now current for this issuer. Indexed, so a
    ///        consumer can prove a specific root was published without scanning data.
    /// @param epoch The 1-based epoch this root occupies. Monotonic per DID.
    /// @param timestamp `block.timestamp` at anchoring, the basis for [isRootRecent].
    event RootUpdated(
        string indexed didIndex,
        string did,
        bytes32 indexed root,
        uint256 epoch,
        uint256 timestamp
    );

    /// @notice Emitted when a single credential is revoked. Terminal: never reversed.
    /// @param didIndex The DID as an indexed topic (a keccak hash; see [RootUpdated]).
    /// @param did The DID, readable, in the log data.
    /// @param cid The credential id, indexed for direct lookup.
    /// @param revoker The caller, which is the issuer's chain operator at that moment.
    ///        Recorded because the operator can be rotated, so "who revoked this" is
    ///        not answerable from current state alone.
    /// @param timestamp `block.timestamp` at revocation.
    event Revoked(
        string indexed didIndex,
        string did,
        bytes32 indexed cid,
        address revoker,
        uint256 timestamp
    );

    // ───────────── Errors ─────────────

    /// @notice The caller is not the chain operator recorded for this DID.
    error NotIssuer(address caller, address expected);
    /// @notice The DID has no chain operator in IdentityRegistry, so it is either
    ///         unregistered or was never given one.
    error UnknownIssuer(string did);
    /// @notice The issuer is registered but deactivated. Applies to [updateRoot]
    ///         only; [revoke] is allowed to proceed.
    error IssuerInactive(string did);
    /// @notice The credential is already revoked. Revocation is terminal, so this is
    ///         a redundant call rather than a state change.
    error AlreadyRevoked(bytes32 cid);

    // ───────────── Mutators (onlyIssuer) ─────────────

    /// @notice Anchor a new Merkle root for the issuer, advancing its epoch by one.
    /// @dev Callable only by the DID's recorded chain operator, only while that issuer
    ///      is ACTIVE, and only while the contract is not paused. The active check is
    ///      not redundant with the operator check: deactivating an issuer does not
    ///      clear its operator, so without it a compromised key kept advancing the
    ///      root after the issuer had been deactivated in response to that very
    ///      compromise.
    /// @param did The issuer DID.
    /// @param root The new Merkle root. Not validated: `bytes32(0)` is accepted and
    ///        would become the current root, so the caller owns that.
    function updateRoot(string calldata did, bytes32 root) external;

    /// @notice Mark one credential permanently revoked.
    /// @dev Callable by the DID's chain operator whether or not the issuer is still
    ///      active, and NOT blocked by pause. Both exemptions are intentional: a
    ///      compromised credential must be killable during an incident. Reverts
    ///      `AlreadyRevoked` on a repeat, so callers should treat that as success.
    /// @param did The issuer DID.
    /// @param cid The credential id to revoke.
    function revoke(string calldata did, bytes32 cid) external;

    // ───────────── Views ─────────────

    /// @notice The issuer's most recently anchored root.
    /// @dev Does not revert for an unknown DID; returns `bytes32(0)`. Since a caller
    ///      may also anchor a zero root, zero means "none anchored, or a zero root
    ///      was anchored" and should be read together with [epochCount].
    /// @param did The issuer DID.
    /// @return The current root, or `bytes32(0)` if no epoch exists.
    function currentRoot(string calldata did) external view returns (bytes32);

    /// @notice The root and anchoring time at a specific epoch.
    /// @dev Does not revert for an unknown DID or a non-existent epoch: both return
    ///      zeroes. A zero timestamp is the reliable "no such epoch" signal.
    /// @param did The issuer DID.
    /// @param epoch The 1-based epoch to read.
    /// @return root The root at that epoch, or `bytes32(0)`.
    /// @return timestamp `block.timestamp` when it was anchored, or 0 if none.
    function rootAt(string calldata did, uint256 epoch)
        external
        view
        returns (bytes32 root, uint64 timestamp);

    /// @notice How many epochs the issuer has anchored, which is also its current
    ///         epoch number.
    /// @dev Does not revert. Returns 0 before the first anchor, so 0 is never a
    ///      valid epoch.
    /// @param did The issuer DID.
    /// @return The current, and highest, epoch number for this DID.
    function epochCount(string calldata did) external view returns (uint256);

    /// @notice Whether a specific credential has been revoked.
    /// @dev Does not revert. Keyed by `keccak256(abi.encode(did, cid))`, so a
    ///      revocation is scoped to its issuer and one issuer cannot revoke
    ///      another's credential id.
    /// @param did The issuer DID.
    /// @param cid The credential id.
    /// @return True if revoked.
    function isRevoked(string calldata did, bytes32 cid) external view returns (bool);

    /// @notice Whether `root` is the issuer's newest root right now.
    /// @dev Does not revert; false for an unknown DID. Strict: a root that was
    ///      current until the last anchor returns false. Use [isRootRecent] to allow
    ///      a window.
    /// @param did The issuer DID.
    /// @param root The root to test.
    /// @return True only if this is the latest anchored root.
    function isRootCurrent(string calldata did, bytes32 root) external view returns (bool);

    /// @notice True if `root` was the current root at any point within the last
    ///         `windowSec` seconds (bounded scan, max 100 epochs back).
    /// @dev Does not revert; false for an unknown DID. TWO reasons this returns false
    ///      that are not "the root is wrong", and a caller that conflates them will
    ///      report a valid credential invalid:
    ///
    ///      1. The scan stops after `MAX_RECENT_SCAN` (100) epochs, so a root older
    ///         than the last 100 anchors is unreachable here regardless of
    ///         `windowSec`, and needs an off-chain indexer.
    ///      2. The walk exits early at the first epoch older than the window. That is
    ///         only sound because timestamps are non-decreasing across epochs, which
    ///         holds because each is `block.timestamp` at anchoring.
    ///
    ///      Cost scales with the scan: a caller-supplied `windowSec` large enough to
    ///      reach the 100-epoch floor is roughly 200 cold storage reads, so an
    ///      on-chain consumer forwarding an untrusted window should bound it.
    /// @param did The issuer DID.
    /// @param root The root to look for.
    /// @param windowSec How far back to accept, in seconds, from `block.timestamp`.
    /// @return True if the root was current within both the window and the scan limit.
    function isRootRecent(
        string calldata did,
        bytes32 root,
        uint256 windowSec
    ) external view returns (bool);
}
