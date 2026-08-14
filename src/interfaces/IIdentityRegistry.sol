// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IIdentityRegistry
/// @notice Public record of registered Elabify issuers and their post-quantum
///         public keys (ML-DSA-65 signing key + ML-KEM-768 KEM key).
/// @dev Specification: code/smart-contracts/README.md §4. Phase 0 single-EOA
///      ownership; M3 proper ownership transfers to a multisig per ADR-0007.
interface IIdentityRegistry {
    // ───────────── Events ─────────────

    /// @notice Emitted when a new issuer DID is registered for the first time.
    event IssuerRegistered(
        string indexed didIndex,
        string did,
        bytes mlDsaPubkey,
        bytes mlKemPubkey,
        address chainOperator,
        uint256 epoch
    );

    /// @notice Emitted when an existing issuer's keys are rotated.
    event IssuerRotated(
        string indexed didIndex,
        string did,
        bytes oldMlDsaPubkey,
        bytes newMlDsaPubkey,
        uint256 epoch
    );

    /// @notice Emitted when an issuer is deactivated (history preserved, not deleted).
    event IssuerDeactivated(string indexed didIndex, string did, uint256 epoch);

    /// @notice Emitted when a deactivated issuer is restored to active.
    event IssuerReactivated(string indexed didIndex, string did, uint256 epoch);

    /// @notice Emitted when an issuer's chain-operator address (the EOA / contract
    ///         allowed to call RevocationRegistry on behalf of this DID) changes.
    event ChainOperatorSet(string indexed didIndex, string did, address oldOperator, address newOperator);

    // ───────────── Errors ─────────────

    error AlreadyRegistered(string did);
    error NotRegistered(string did);
    error InvalidPubkeyLength(uint256 actual, uint256 expected);
    error EmptyDid();
    error ZeroChainOperator();

    // ───────────── Mutators (REGISTRAR_ROLE) ─────────────

    function registerIssuer(
        string calldata did,
        bytes calldata mlDsaPubkey,
        bytes calldata mlKemPubkey,
        address chainOperator
    ) external;

    function rotateIssuer(
        string calldata did,
        bytes calldata newMlDsaPubkey,
        bytes calldata newMlKemPubkey
    ) external;

    function deactivateIssuer(string calldata did) external;

    function reactivateIssuer(string calldata did) external;

    function setChainOperator(string calldata did, address operator) external;

    // ───────────── Views ─────────────

    function isRegistered(string calldata did) external view returns (bool);

    function isActive(string calldata did) external view returns (bool);

    function getIssuerPubkey(string calldata did)
        external
        view
        returns (bytes memory mlDsaPubkey, bytes memory mlKemPubkey);

    function getHistoricalPubkey(string calldata did, uint256 epoch)
        external
        view
        returns (bytes memory mlDsaPubkey, bytes memory mlKemPubkey);

    function getCurrentEpoch(string calldata did) external view returns (uint256);

    function getChainOperator(string calldata did) external view returns (address);
}
