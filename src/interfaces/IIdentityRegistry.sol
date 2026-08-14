// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IIdentityRegistry
/// @notice Public record of registered Elabify issuers and their post-quantum
///         public keys (ML-DSA-65 signing key + ML-KEM-768 KEM key).
/// @dev Specification: code/smart-contracts/README.md §4. Phase 0 single-EOA
///      ownership; M3 proper ownership transfers to a multisig per ADR-0007.
///
///      Two distinctions run through this interface and are easy to get wrong:
///
///      1. REGISTERED is not ACTIVE. A deactivated issuer stays registered, keeps
///         its published keys and keeps its recorded chain operator. Anything
///         deciding whether to trust a credential must read [isActive], not
///         [isRegistered].
///      2. The VIEWS DISAGREE about unknown DIDs. [getIssuerPubkey] and
///         [getHistoricalPubkey] revert `NotRegistered`, while [isRegistered],
///         [isActive], [getCurrentEpoch] and [getChainOperator] return a zero
///         value. A caller that treats a zero return as "not registered" is right;
///         one that expects a revert from all of them is not.
interface IIdentityRegistry {
    // ───────────── Events ─────────────

    /// @notice Emitted when a new issuer DID is registered for the first time.
    /// @param didIndex The DID, indexed so consumers can filter by issuer. Solidity
    ///        stores an indexed dynamic string as `keccak256(utf8(did))`, so this
    ///        topic is a hash and not readable text.
    /// @param did The DID again, unindexed, so the readable value is in the log data.
    /// @param mlDsaPubkey The ML-DSA-65 signing key, 1952 bytes.
    /// @param mlKemPubkey The ML-KEM-768 key-encapsulation key, 1184 bytes.
    /// @param chainOperator Address allowed to write to RevocationRegistry for this DID.
    /// @param epoch The key epoch created by this registration; always 1.
    event IssuerRegistered(
        string indexed didIndex,
        string did,
        bytes mlDsaPubkey,
        bytes mlKemPubkey,
        address chainOperator,
        uint256 epoch
    );

    /// @notice Emitted when an existing issuer's keys are rotated.
    /// @param didIndex The DID as an indexed topic (a keccak hash; see [IssuerRegistered]).
    /// @param did The DID, readable, in the log data.
    /// @param oldMlDsaPubkey The signing key that was current before this rotation.
    /// @param newMlDsaPubkey The signing key that is current after it.
    /// @param epoch The new epoch. Credentials signed under earlier epochs stay
    ///        verifiable via [getHistoricalPubkey].
    event IssuerRotated(
        string indexed didIndex,
        string did,
        bytes oldMlDsaPubkey,
        bytes newMlDsaPubkey,
        uint256 epoch
    );

    /// @notice Emitted when an issuer is deactivated (history preserved, not deleted).
    /// @param didIndex The DID as an indexed topic (a keccak hash).
    /// @param did The DID, readable, in the log data.
    /// @param epoch The epoch current at the moment of deactivation. Unchanged by it.
    event IssuerDeactivated(string indexed didIndex, string did, uint256 epoch);

    /// @notice Emitted when a deactivated issuer is restored to active.
    /// @param didIndex The DID as an indexed topic (a keccak hash).
    /// @param did The DID, readable, in the log data.
    /// @param epoch The epoch current at the moment of reactivation. Unchanged by it,
    ///        so credentials issued before the deactivation become valid again rather
    ///        than needing re-issuance.
    event IssuerReactivated(string indexed didIndex, string did, uint256 epoch);

    /// @notice Emitted when an issuer's chain-operator address (the EOA / contract
    ///         allowed to call RevocationRegistry on behalf of this DID) changes.
    /// @param didIndex The DID as an indexed topic (a keccak hash).
    /// @param did The DID, readable, in the log data.
    /// @param oldOperator The operator being replaced. Zero on the first assignment
    ///        only if registration somehow left it unset, which registration forbids.
    /// @param newOperator The operator taking over. Never the zero address.
    event ChainOperatorSet(string indexed didIndex, string did, address oldOperator, address newOperator);

    // ───────────── Errors ─────────────

    /// @notice The DID already has a record; use [rotateIssuer] to change its keys.
    error AlreadyRegistered(string did);
    /// @notice No record exists for the DID.
    error NotRegistered(string did);
    /// @notice A supplied public key was not exactly the length its algorithm requires.
    error InvalidPubkeyLength(uint256 actual, uint256 expected);
    /// @notice The DID string was empty.
    error EmptyDid();
    /// @notice The chain operator was the zero address, which would leave the
    ///         issuer's revocation writes permanently unauthorised.
    error ZeroChainOperator();

    // ───────────── Mutators (REGISTRAR_ROLE) ─────────────

    /// @notice Register a new issuer DID with its initial key pair, starting at epoch 1.
    /// @dev REGISTRAR_ROLE, and blocked while paused. Reverts `AlreadyRegistered` for
    ///      a DID that already has a record: this function can never reactivate or
    ///      re-key an existing issuer, which is why [reactivateIssuer] exists.
    /// @param did The issuer DID. Must be non-empty (`EmptyDid`).
    /// @param mlDsaPubkey ML-DSA-65 signing key. Must be exactly 1952 bytes.
    /// @param mlKemPubkey ML-KEM-768 KEM key. Must be exactly 1184 bytes.
    /// @param chainOperator Address permitted to write revocation state for this DID.
    ///        Must be non-zero (`ZeroChainOperator`).
    function registerIssuer(
        string calldata did,
        bytes calldata mlDsaPubkey,
        bytes calldata mlKemPubkey,
        address chainOperator
    ) external;

    /// @notice Replace an issuer's current keys, advancing its epoch by one and
    ///         retaining the previous keys for historical verification.
    /// @dev REGISTRAR_ROLE, and blocked while paused. Reverts `NotRegistered` for an
    ///      unknown DID. Deliberately leaves `active` and the chain operator alone: a
    ///      rotation is a key change, not a trust or authority change.
    /// @param did The issuer DID. Must already be registered.
    /// @param newMlDsaPubkey The replacement ML-DSA-65 key. Must be exactly 1952 bytes.
    /// @param newMlKemPubkey The replacement ML-KEM-768 key. Must be exactly 1184 bytes.
    function rotateIssuer(
        string calldata did,
        bytes calldata newMlDsaPubkey,
        bytes calldata newMlKemPubkey
    ) external;

    /// @notice Mark an issuer inactive, so every credential it issued stops
    ///         verifying, without deleting its record or key history.
    /// @dev REGISTRAR_ROLE, and deliberately callable EVEN WHILE PAUSED: killing a
    ///      compromised issuer must never be blocked by an emergency pause. Note it
    ///      does NOT clear the chain operator, so revocation authority survives
    ///      deactivation; RevocationRegistry gates root updates on `isActive`
    ///      separately for that reason.
    /// @param did The issuer DID. Must already be registered.
    function deactivateIssuer(string calldata did) external;

    /// @notice Restore a deactivated issuer to active, keeping its epoch and keys.
    /// @dev REGISTRAR_ROLE, and blocked while paused. The asymmetry against
    ///      [deactivateIssuer] is intended: killing a compromised issuer must always
    ///      be possible, restoring one must not bypass a pause. Reverts
    ///      `NotRegistered` for an unknown DID.
    /// @param did The issuer DID. Must already be registered. Calling this on an
    ///        already-active issuer is a no-op that still emits.
    function reactivateIssuer(string calldata did) external;

    /// @notice Change which address may write revocation state on behalf of a DID.
    /// @dev REGISTRAR_ROLE, and blocked while paused. This is the issuer's
    ///      key-rotation seam for its hot operator key, independent of its ML-DSA keys.
    /// @param did The issuer DID. Must already be registered.
    /// @param operator The new operator. Must be non-zero (`ZeroChainOperator`).
    function setChainOperator(string calldata did, address operator) external;

    // ───────────── Views ─────────────

    /// @notice Whether a record exists for the DID, active or not.
    /// @dev Does not revert for an unknown DID. This is NOT a trust check: a
    ///      deactivated issuer still returns true. Use [isActive] for that.
    /// @param did The issuer DID.
    /// @return True if the DID has ever been registered.
    function isRegistered(string calldata did) external view returns (bool);

    /// @notice Whether the issuer is registered AND currently active.
    /// @dev The check a verifier should use. Does not revert for an unknown DID; it
    ///      returns false, which is the safe reading.
    /// @param did The issuer DID.
    /// @return True only if the DID is registered and has not been deactivated.
    function isActive(string calldata did) external view returns (bool);

    /// @notice The issuer's current key pair.
    /// @dev Reverts `NotRegistered` for an unknown DID, unlike the boolean views.
    ///      Returns the keys of a DEACTIVATED issuer too, so a caller verifying a
    ///      signature must check [isActive] as well.
    /// @param did The issuer DID.
    /// @return mlDsaPubkey The current ML-DSA-65 signing key.
    /// @return mlKemPubkey The current ML-KEM-768 KEM key.
    function getIssuerPubkey(string calldata did)
        external
        view
        returns (bytes memory mlDsaPubkey, bytes memory mlKemPubkey);

    /// @notice The key pair an issuer held at a given epoch, for verifying a
    ///         credential signed before a rotation.
    /// @dev Reverts `NotRegistered` for an unknown DID. An epoch that never existed
    ///      does NOT revert: it returns two EMPTY byte strings. Treat a zero-length
    ///      key as "no such epoch" rather than passing it to a verifier.
    /// @param did The issuer DID.
    /// @param epoch The 1-based epoch to look up.
    /// @return mlDsaPubkey The ML-DSA-65 key at that epoch, or empty if none.
    /// @return mlKemPubkey The ML-KEM-768 key at that epoch, or empty if none.
    function getHistoricalPubkey(string calldata did, uint256 epoch)
        external
        view
        returns (bytes memory mlDsaPubkey, bytes memory mlKemPubkey);

    /// @notice The issuer's current key epoch.
    /// @dev Does not revert. Returns 0 for an unknown DID, so 0 is never a valid
    ///      epoch and can be used as the sentinel.
    /// @param did The issuer DID.
    /// @return The 1-based current epoch, or 0 if the DID is not registered.
    function getCurrentEpoch(string calldata did) external view returns (uint256);

    /// @notice The address permitted to write revocation state for this DID.
    /// @dev Does not revert. Returns the zero address for an unknown DID, and keeps
    ///      returning the operator after deactivation.
    /// @param did The issuer DID.
    /// @return The recorded chain operator, or the zero address if none.
    function getChainOperator(string calldata did) external view returns (address);
}
