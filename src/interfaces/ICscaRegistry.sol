// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ICscaRegistry
/// @notice Public, append-only record of the Country Signing Certificate
///         Authorities (CSCAs) an Elabify deployment trusts to chain ICAO
///         9303 passports (ADR-0050). Each entry is keyed by the SHA-256 of
///         the CSCA certificate's DER bytes, mirroring the issuer-signed
///         `cscaCertId` claim a passport credential carries, so a verifier
///         can independently confirm:
///             Country -> anchored CSCA -> issuer-signed claim -> attribute.
/// @dev    The ONE residual issuer-trusted link (that the passport actually
///         chained to that CSCA at issuance) is documented in ADR-0050 and
///         is out of scope until ZK (Level 2). Optional + passport-gated:
///         issuers that do not mint passport credentials never deploy this
///         contract. Append-only: entries are never deleted; a withdrawn or
///         rotated CSCA is retired by tightening its `validTo`.
interface ICscaRegistry {
    // ───────────── Types ─────────────

    /// @notice One trust anchor. `registered` distinguishes an absent entry
    ///         from a zero-valued one. `countryCode` is ISO 3166-1 alpha-2;
    ///         `source` is the origin (master-list / file name) for audit.
    struct CscaRecord {
        bool registered;
        uint64 validFrom;
        uint64 validTo;
        string countryCode;
        string source;
    }

    /// @notice Batch input for idempotent catch-up anchoring.
    struct CscaInput {
        bytes32 certHash;
        uint64 validFrom;
        uint64 validTo;
        string countryCode;
        string source;
    }

    // ───────────── Events ─────────────

    /// @notice Emitted when a CSCA certificate hash is anchored for the first time.
    event CscaAnchored(
        bytes32 indexed certHash,
        string countryCode,
        uint64 validFrom,
        uint64 validTo,
        string source
    );

    /// @notice Emitted when an anchored CSCA's validity end is changed (e.g. a
    ///         CSCA withdrawn before its printed expiry). Append-only: the
    ///         entry is retired, never removed.
    event CscaValidToUpdated(bytes32 indexed certHash, uint64 oldValidTo, uint64 newValidTo);

    // ───────────── Errors ─────────────

    error AlreadyAnchored(bytes32 certHash);
    error NotAnchored(bytes32 certHash);
    error ZeroCertHash();
    error EmptyCountryCode();
    error InvalidValidityWindow(uint64 validFrom, uint64 validTo);

    // ───────────── Mutators (REGISTRAR_ROLE) ─────────────

    /// @notice Anchor a single CSCA. Reverts if `certHash` is already anchored
    ///         (use {anchorCscaBatch} for idempotent re-runnable catch-up).
    function anchorCsca(
        bytes32 certHash,
        uint64 validFrom,
        uint64 validTo,
        string calldata countryCode,
        string calldata source
    ) external;

    /// @notice Anchor many CSCAs at once, SKIPPING any already-anchored hash so
    ///         the call is idempotent and safe to re-run (the one-time prod
    ///         catch-up + every CSCA-bundle refresh). Returns the count newly
    ///         anchored this call.
    function anchorCscaBatch(CscaInput[] calldata entries) external returns (uint256 anchored);

    /// @notice Tighten (or extend) an anchored CSCA's validity end. Append-only
    ///         retirement of a withdrawn / rotated anchor; never deletes.
    function setValidTo(bytes32 certHash, uint64 validTo) external;

    // ───────────── Views ─────────────

    function isAnchored(bytes32 certHash) external view returns (bool);

    function getCsca(bytes32 certHash) external view returns (CscaRecord memory);

    /// @notice True iff `certHash` is anchored AND `timestamp` falls within its
    ///         [validFrom, validTo] window. The verifier's one-call check that
    ///         a credential's `cscaCertId` was a trusted anchor at issuance.
    function isValidAt(bytes32 certHash, uint64 timestamp) external view returns (bool);

    /// @notice ISO 3166-1 alpha-2 country of an anchored CSCA ("" if absent).
    function countryOf(bytes32 certHash) external view returns (string memory);

    /// @notice Number of distinct CSCA hashes ever anchored (append-only count).
    function count() external view returns (uint256);
}
