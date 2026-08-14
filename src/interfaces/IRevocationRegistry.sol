// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IRevocationRegistry
/// @notice Per-issuer current Merkle root + per-credential revocation flag.
///         Issuers (their registered chain operator address) write here every
///         time they sign and anchor a new credential.
/// @dev Specification: code/smart-contracts/README.md §5.
interface IRevocationRegistry {
    // ───────────── Events ─────────────

    event RootUpdated(
        string indexed didIndex,
        string did,
        bytes32 indexed root,
        uint256 epoch,
        uint256 timestamp
    );

    event Revoked(
        string indexed didIndex,
        string did,
        bytes32 indexed cid,
        address revoker,
        uint256 timestamp
    );

    // ───────────── Errors ─────────────

    error NotIssuer(address caller, address expected);
    error UnknownIssuer(string did);
    error IssuerInactive(string did);
    error AlreadyRevoked(bytes32 cid);

    // ───────────── Mutators (onlyIssuer) ─────────────

    function updateRoot(string calldata did, bytes32 root) external;

    function revoke(string calldata did, bytes32 cid) external;

    // ───────────── Views ─────────────

    function currentRoot(string calldata did) external view returns (bytes32);

    function rootAt(string calldata did, uint256 epoch)
        external
        view
        returns (bytes32 root, uint64 timestamp);

    function epochCount(string calldata did) external view returns (uint256);

    function isRevoked(string calldata did, bytes32 cid) external view returns (bool);

    function isRootCurrent(string calldata did, bytes32 root) external view returns (bool);

    /// @notice True if `root` was the current root at any point within the last
    ///         `windowSec` seconds (bounded scan, max 100 epochs back).
    function isRootRecent(
        string calldata did,
        bytes32 root,
        uint256 windowSec
    ) external view returns (bool);
}
