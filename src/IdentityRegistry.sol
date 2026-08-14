// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MusnadAdminUpgradeable} from "./base/MusnadAdminUpgradeable.sol";

import {IIdentityRegistry} from "./interfaces/IIdentityRegistry.sol";

/// @title IdentityRegistry
/// @notice Issuer DID registry holding per-issuer ML-DSA-65 + ML-KEM-768
///         public keys, chain-operator address, and an append-only epoch
///         history of past keys. Writes are REGISTRAR_ROLE-gated (ADR-0072);
///         production grants DEFAULT_ADMIN / UPGRADER to a multisig+timelock and
///         PAUSER to a faster incident-response key per ADR-0007 / ADR-0041.
/// @dev    UUPS-upgradeable (ADR-0041): deployed behind an ERC1967 proxy. The
///         admin layer (roles, pause, rescue, `_authorizeUpgrade`) lives in
///         [MusnadAdminUpgradeable]. Storage uses OZ v5 ERC-7201 namespaced
///         layout for the inherited modules (the base adds no sequential slots);
///         a trailing `__gap` reserves room for future fields in THIS contract.
contract IdentityRegistry is MusnadAdminUpgradeable, IIdentityRegistry {
    /// @notice Exact byte length of an ML-DSA-65 (FIPS 204) public key. Enforced on
    ///         registration and rotation, so a truncated or padded key is rejected
    ///         rather than stored and later failing every signature check.
    uint256 public constant ML_DSA_65_PUBKEY_LENGTH = 1952;

    /// @notice Exact byte length of an ML-KEM-768 (FIPS 203) public key. Same reason.
    uint256 public constant ML_KEM_768_PUBKEY_LENGTH = 1184;

    struct IssuerRecord {
        bool registered;
        bool active;
        uint256 currentEpoch; // 1-based; 0 means none yet
        address chainOperator;
        bytes currentMlDsaPubkey;
        bytes currentMlKemPubkey;
        mapping(uint256 => bytes) mlDsaPubkeyByEpoch;
        mapping(uint256 => bytes) mlKemPubkeyByEpoch;
    }

    mapping(string => IssuerRecord) private _issuers;

    /// @dev Reserved storage for future variables in this contract (50 slots).
    uint256[50] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialize the proxy. Replaces the constructor for the
    ///         upgradeable deployment; runs exactly once against proxy storage.
    ///         Grants all admin roles to `initialOwner`; production splits duties
    ///         afterward (grant UPGRADER to a timelock, PAUSER to a faster key,
    ///         REGISTRAR to issuer-ops, then revoke the bootstrap admin).
    /// @param initialOwner Bootstrap holder of every role. A single key here is the
    ///        deploy-time state, not the production one.
    function initialize(address initialOwner) external initializer {
        __MusnadAdmin_init(initialOwner);
    }

    // ───────────── Mutators ─────────────

    /// @inheritdoc IIdentityRegistry
    function registerIssuer(
        string calldata did,
        bytes calldata mlDsaPubkey,
        bytes calldata mlKemPubkey,
        address chainOperator
    ) external onlyRole(REGISTRAR_ROLE) whenNotPaused {
        _validateDid(did);
        _validatePubkeyLength(mlDsaPubkey.length, ML_DSA_65_PUBKEY_LENGTH);
        _validatePubkeyLength(mlKemPubkey.length, ML_KEM_768_PUBKEY_LENGTH);
        if (chainOperator == address(0)) revert ZeroChainOperator();

        IssuerRecord storage rec = _issuers[did];
        if (rec.registered) revert AlreadyRegistered(did);

        rec.registered = true;
        rec.active = true;
        rec.currentEpoch = 1;
        rec.chainOperator = chainOperator;
        rec.currentMlDsaPubkey = mlDsaPubkey;
        rec.currentMlKemPubkey = mlKemPubkey;
        rec.mlDsaPubkeyByEpoch[1] = mlDsaPubkey;
        rec.mlKemPubkeyByEpoch[1] = mlKemPubkey;

        emit IssuerRegistered(did, did, mlDsaPubkey, mlKemPubkey, chainOperator, 1);
    }

    /// @inheritdoc IIdentityRegistry
    function rotateIssuer(
        string calldata did,
        bytes calldata newMlDsaPubkey,
        bytes calldata newMlKemPubkey
    ) external onlyRole(REGISTRAR_ROLE) whenNotPaused {
        _validatePubkeyLength(newMlDsaPubkey.length, ML_DSA_65_PUBKEY_LENGTH);
        _validatePubkeyLength(newMlKemPubkey.length, ML_KEM_768_PUBKEY_LENGTH);

        IssuerRecord storage rec = _issuers[did];
        if (!rec.registered) revert NotRegistered(did);

        bytes memory oldMlDsa = rec.currentMlDsaPubkey;
        uint256 newEpoch = rec.currentEpoch + 1;
        rec.currentEpoch = newEpoch;
        rec.currentMlDsaPubkey = newMlDsaPubkey;
        rec.currentMlKemPubkey = newMlKemPubkey;
        rec.mlDsaPubkeyByEpoch[newEpoch] = newMlDsaPubkey;
        rec.mlKemPubkeyByEpoch[newEpoch] = newMlKemPubkey;

        emit IssuerRotated(did, did, oldMlDsa, newMlDsaPubkey, newEpoch);
    }

    /// @inheritdoc IIdentityRegistry
    /// @dev Safety write: intentionally callable even when paused, so a
    ///      compromised issuer can always be deactivated during an incident.
    function deactivateIssuer(string calldata did) external onlyRole(REGISTRAR_ROLE) {
        IssuerRecord storage rec = _issuers[did];
        if (!rec.registered) revert NotRegistered(did);
        rec.active = false;
        emit IssuerDeactivated(did, did, rec.currentEpoch);
    }

    /// @inheritdoc IIdentityRegistry
    /// @dev Administrative write, so unlike `deactivateIssuer` it is paused-gated.
    ///      The asymmetry is deliberate: killing a compromised issuer must always
    ///      be possible, restoring one must not bypass an emergency pause.
    ///
    ///      Without this, deactivation was irreversible. `active` was set true only
    ///      inside `registerIssuer`, which reverts `AlreadyRegistered` for a known
    ///      DID, so one mistaken REGISTRAR call permanently invalidated every
    ///      credential that issuer had ever issued, and recovery meant a UUPS
    ///      upgrade plus a live ceremony.
    function reactivateIssuer(string calldata did)
        external
        onlyRole(REGISTRAR_ROLE)
        whenNotPaused
    {
        IssuerRecord storage rec = _issuers[did];
        if (!rec.registered) revert NotRegistered(did);
        rec.active = true;
        emit IssuerReactivated(did, did, rec.currentEpoch);
    }

    /// @inheritdoc IIdentityRegistry
    function setChainOperator(string calldata did, address operator)
        external
        onlyRole(REGISTRAR_ROLE)
        whenNotPaused
    {
        if (operator == address(0)) revert ZeroChainOperator();
        IssuerRecord storage rec = _issuers[did];
        if (!rec.registered) revert NotRegistered(did);
        address old = rec.chainOperator;
        rec.chainOperator = operator;
        emit ChainOperatorSet(did, did, old, operator);
    }

    // ───────────── Views ─────────────

    /// @inheritdoc IIdentityRegistry
    function isRegistered(string calldata did) external view returns (bool) {
        return _issuers[did].registered;
    }

    /// @inheritdoc IIdentityRegistry
    function isActive(string calldata did) external view returns (bool) {
        IssuerRecord storage rec = _issuers[did];
        return rec.registered && rec.active;
    }

    /// @inheritdoc IIdentityRegistry
    function getIssuerPubkey(string calldata did)
        external
        view
        returns (bytes memory mlDsaPubkey, bytes memory mlKemPubkey)
    {
        IssuerRecord storage rec = _issuers[did];
        if (!rec.registered) revert NotRegistered(did);
        return (rec.currentMlDsaPubkey, rec.currentMlKemPubkey);
    }

    /// @inheritdoc IIdentityRegistry
    function getHistoricalPubkey(string calldata did, uint256 epoch)
        external
        view
        returns (bytes memory mlDsaPubkey, bytes memory mlKemPubkey)
    {
        IssuerRecord storage rec = _issuers[did];
        if (!rec.registered) revert NotRegistered(did);
        return (rec.mlDsaPubkeyByEpoch[epoch], rec.mlKemPubkeyByEpoch[epoch]);
    }

    /// @inheritdoc IIdentityRegistry
    function getCurrentEpoch(string calldata did) external view returns (uint256) {
        return _issuers[did].currentEpoch;
    }

    /// @inheritdoc IIdentityRegistry
    function getChainOperator(string calldata did) external view returns (address) {
        return _issuers[did].chainOperator;
    }

    // ───────────── Internal ─────────────

    function _validateDid(string calldata did) private pure {
        if (bytes(did).length == 0) revert EmptyDid();
    }

    function _validatePubkeyLength(uint256 actual, uint256 expected) private pure {
        if (actual != expected) revert InvalidPubkeyLength(actual, expected);
    }
}
