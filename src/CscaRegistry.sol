// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MusnadAdminUpgradeable} from "./base/MusnadAdminUpgradeable.sol";

import {ICscaRegistry} from "./interfaces/ICscaRegistry.sol";

/// @title CscaRegistry
/// @notice Append-only on-chain set of trusted ICAO 9303 Country Signing
///         Certificate Authorities, keyed by certificate SHA-256 (ADR-0050).
///         A passport credential carries the matched CSCA's hash as the
///         issuer-signed `cscaCertId` claim; a verifier resolves that hash
///         here to confirm Country -> anchored CSCA -> issuer claim ->
///         attribute, with no trust in the issuer for the registry lookup.
/// @dev    UUPS-upgradeable (ADR-0041): deployed behind an ERC1967 proxy. The
///         admin layer (roles, pause, rescue, `_authorizeUpgrade`) lives in
///         [MusnadAdminUpgradeable] (ADR-0072). Writes are REGISTRAR_ROLE-gated:
///         the CSCA pool is a deployment-level trust input maintained by the
///         operator who runs the issuer, not a per-issuer artifact. OPTIONAL +
///         passport-gated: deployed only for issuers whose enabled schemas
///         include passport-v1, so non-passport deployments carry no contract
///         and no cost. A trailing `__gap` reserves room for future fields.
contract CscaRegistry is MusnadAdminUpgradeable, ICscaRegistry {
    mapping(bytes32 => CscaRecord) private _certs;

    /// @dev Append-only count of distinct hashes ever anchored.
    uint256 private _count;

    /// @dev Reserved storage for future variables in this contract (50 slots).
    uint256[50] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialize the proxy. Grants all admin roles to `initialOwner`;
    ///         production splits duties afterward (UPGRADER -> timelock, PAUSER ->
    ///         fast key, REGISTRAR -> issuer-ops, then revoke the bootstrap admin).
    /// @param initialOwner Bootstrap holder of every role; production splits duties
    ///        afterward and revokes this key.
    function initialize(address initialOwner) external initializer {
        __MusnadAdmin_init(initialOwner);
    }

    // ───────────── Mutators ─────────────

    /// @inheritdoc ICscaRegistry
    function anchorCsca(
        bytes32 certHash,
        uint64 validFrom,
        uint64 validTo,
        string calldata countryCode,
        string calldata source
    ) external onlyRole(REGISTRAR_ROLE) whenNotPaused {
        _validate(certHash, validFrom, validTo, countryCode);
        if (_certs[certHash].registered) revert AlreadyAnchored(certHash);
        _anchor(certHash, validFrom, validTo, countryCode, source);
    }

    /// @inheritdoc ICscaRegistry
    function anchorCscaBatch(CscaInput[] calldata entries)
        external
        onlyRole(REGISTRAR_ROLE)
        whenNotPaused
        returns (uint256 anchored)
    {
        for (uint256 i = 0; i < entries.length; ) {
            CscaInput calldata e = entries[i];
            // Idempotent: silently skip hashes already on file so the
            // one-time catch-up + every bundle-refresh diff can be re-run.
            if (!_certs[e.certHash].registered) {
                _validate(e.certHash, e.validFrom, e.validTo, e.countryCode);
                _anchor(e.certHash, e.validFrom, e.validTo, e.countryCode, e.source);
                unchecked {
                    anchored++;
                }
            }
            unchecked {
                i++;
            }
        }
    }

    /// @inheritdoc ICscaRegistry
    function setValidTo(bytes32 certHash, uint64 validTo)
        external
        onlyRole(REGISTRAR_ROLE)
        whenNotPaused
    {
        CscaRecord storage rec = _certs[certHash];
        if (!rec.registered) revert NotAnchored(certHash);
        if (validTo < rec.validFrom) revert InvalidValidityWindow(rec.validFrom, validTo);
        uint64 old = rec.validTo;
        rec.validTo = validTo;
        emit CscaValidToUpdated(certHash, old, validTo);
    }

    // ───────────── Views ─────────────

    /// @inheritdoc ICscaRegistry
    function isAnchored(bytes32 certHash) external view returns (bool) {
        return _certs[certHash].registered;
    }

    /// @inheritdoc ICscaRegistry
    function getCsca(bytes32 certHash) external view returns (CscaRecord memory) {
        return _certs[certHash];
    }

    /// @inheritdoc ICscaRegistry
    function isValidAt(bytes32 certHash, uint64 timestamp) external view returns (bool) {
        CscaRecord storage rec = _certs[certHash];
        return rec.registered && timestamp >= rec.validFrom && timestamp <= rec.validTo;
    }

    /// @inheritdoc ICscaRegistry
    function countryOf(bytes32 certHash) external view returns (string memory) {
        return _certs[certHash].countryCode;
    }

    /// @inheritdoc ICscaRegistry
    function count() external view returns (uint256) {
        return _count;
    }

    // ───────────── Internal ─────────────

    function _validate(
        bytes32 certHash,
        uint64 validFrom,
        uint64 validTo,
        string calldata countryCode
    ) private pure {
        if (certHash == bytes32(0)) revert ZeroCertHash();
        if (bytes(countryCode).length == 0) revert EmptyCountryCode();
        if (validTo < validFrom) revert InvalidValidityWindow(validFrom, validTo);
    }

    function _anchor(
        bytes32 certHash,
        uint64 validFrom,
        uint64 validTo,
        string calldata countryCode,
        string calldata source
    ) private {
        _certs[certHash] = CscaRecord({
            registered: true,
            validFrom: validFrom,
            validTo: validTo,
            countryCode: countryCode,
            source: source
        });
        unchecked {
            _count++;
        }
        emit CscaAnchored(certHash, countryCode, validFrom, validTo, source);
    }
}
