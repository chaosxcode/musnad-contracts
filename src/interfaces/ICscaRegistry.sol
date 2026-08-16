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
    /// @param certHash SHA-256 of the CSCA certificate's DER bytes, indexed so a
    ///        verifier can look up one anchor without scanning.
    /// @param countryCode ISO 3166-1 alpha-2 country the CSCA belongs to.
    /// @param validFrom Start of the validity window, unix seconds, inclusive.
    /// @param validTo End of the validity window, unix seconds, inclusive.
    /// @param source Where the entry came from (master list or file name), for audit.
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
    /// @param certHash SHA-256 of the CSCA certificate's DER bytes, indexed.
    /// @param oldValidTo The window end being replaced.
    /// @param newValidTo The window end taking effect. May be earlier OR later than
    ///        the old value; only going below `validFrom` is rejected.
    event CscaValidToUpdated(bytes32 indexed certHash, uint64 oldValidTo, uint64 newValidTo);

    // ───────────── Errors ─────────────

    error AlreadyAnchored(bytes32 certHash);
    error NotAnchored(bytes32 certHash);
    error ZeroCertHash();
    error EmptyCountryCode();
    error InvalidValidityWindow(uint64 validFrom, uint64 validTo);
    /// @notice `tightenValidTo` was asked to move the window LATER. Use
    ///         `extendValidTo`, which is DEFAULT_ADMIN-gated for that reason.
    error ValidityNotTightened(uint64 current, uint64 requested);
    /// @notice The provenance `source` string exceeded MAX_SOURCE_LENGTH.
    error SourceTooLong(uint256 length);

    // ───────────── Mutators (REGISTRAR_ROLE) ─────────────

    /// @notice Anchor a single CSCA. Reverts if `certHash` is already anchored
    ///         (use {anchorCscaBatch} for idempotent re-runnable catch-up).
    /// @dev REGISTRAR_ROLE, and blocked while paused. Reverts `ZeroCertHash`,
    ///      `EmptyCountryCode`, `InvalidValidityWindow` (if `validTo < validFrom`)
    ///      or `AlreadyAnchored`.
    /// @param certHash SHA-256 of the CSCA certificate's DER bytes. Must be non-zero.
    /// @param validFrom Start of the validity window, unix seconds, inclusive.
    /// @param validTo End of the validity window, unix seconds, inclusive. Must be
    ///        at or after `validFrom`.
    /// @param countryCode ISO 3166-1 alpha-2. Must be non-empty; not otherwise
    ///        validated, so a malformed code is accepted and recorded as given.
    /// @param source Free-text origin for audit. Not validated, may be empty.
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
    /// @dev REGISTRAR_ROLE, and blocked while paused. Skipped entries emit NOTHING,
    ///      so a log-only consumer cannot tell a skipped entry from one that was
    ///      never submitted; reconcile against the return value instead. Validation
    ///      applies only to entries that are actually new, so a malformed entry whose
    ///      hash is already anchored passes silently. The whole call is atomic, so one
    ///      invalid new entry reverts the batch. There is no on-chain size limit:
    ///      batch to fit the block gas limit.
    /// @param entries The candidate anchors. Duplicates within one call are handled
    ///        the same way as pre-existing ones: the first wins, the rest are skipped.
    /// @return anchored How many entries were newly anchored by this call.
    function anchorCscaBatch(CscaInput[] calldata entries) external returns (uint256 anchored);

    /// @notice Retire an anchored CSCA earlier. Append-only retirement of a
    ///         withdrawn / rotated anchor; never deletes, and never extends.
    /// @dev REGISTRAR_ROLE, and blocked while paused. Reverts `NotAnchored`,
    ///      `InvalidValidityWindow` if the new end precedes the recorded
    ///      `validFrom`, or `ValidityNotTightened` if it is LATER than the current
    ///      end. That last one is the point of the split: this used to be one
    ///      `setValidTo` that moved the window either way under an operational
    ///      key, so a compromised registrar could resurrect a withdrawn CSCA by
    ///      pushing `validTo` back into the future.
    ///      Retiring an anchor RETROACTIVELY invalidates it: [isValidAt] compares
    ///      against the window as it stands now, so a credential issued while the
    ///      anchor was valid will stop passing the CSCA tier once the window is
    ///      tightened past its issuance time. That is the intended behaviour for a
    ///      withdrawn CSCA and it is not a historical record.
    /// @param certHash The anchored certificate hash to amend.
    /// @param validTo The new window end, unix seconds, inclusive. Must be <= the
    ///        current end.
    function tightenValidTo(bytes32 certHash, uint64 validTo) external;

    /// @notice Extend an anchored CSCA's validity end, un-retiring it.
    /// @dev DEFAULT_ADMIN_ROLE, not REGISTRAR_ROLE, and blocked while paused. The
    ///      privilege split exists because this is the direction that can make a
    ///      withdrawn CSCA trusted again; production holds DEFAULT_ADMIN in a
    ///      multisig while REGISTRAR runs day-to-day anchoring (ADR-0072).
    /// @param certHash The anchored certificate hash to amend.
    /// @param validTo The new window end, unix seconds, inclusive.
    function extendValidTo(bytes32 certHash, uint64 validTo) external;

    // ───────────── Views ─────────────

    /// @notice Whether this certificate hash has ever been anchored.
    /// @dev Does not revert. Says nothing about validity: an anchor retired via
    ///      [tightenValidTo] is still anchored. Use [isValidAt] to decide trust.
    /// @param certHash The certificate hash to look up.
    /// @return True if an entry exists.
    function isAnchored(bytes32 certHash) external view returns (bool);

    /// @notice The full record for a certificate hash.
    /// @dev Does not revert for an absent hash: it returns a zero-valued struct.
    ///      `registered` is the field that distinguishes absent from zero-valued,
    ///      which is why it exists.
    /// @param certHash The certificate hash to look up.
    /// @return The record, or an all-zero struct with `registered == false`.
    function getCsca(bytes32 certHash) external view returns (CscaRecord memory);

    /// @notice True iff `certHash` is anchored AND `timestamp` falls within its
    ///         [validFrom, validTo] window. The verifier's one-call check that
    ///         a credential's `cscaCertId` was a trusted anchor at issuance.
    /// @dev Does not revert. Both window bounds are INCLUSIVE. An empty registry
    ///      answers false for everything, which is why a verifier must distinguish
    ///      "no CSCA registry configured" from "this registry says no": pointing a
    ///      verifier at an empty registry turns an unknown into a hard negative on
    ///      every passport.
    /// @param certHash The certificate hash from the credential's `cscaCertId` claim.
    /// @param timestamp The moment to test, normally the credential's issuance time.
    /// @return True only if the hash is anchored and the timestamp is inside its window.
    function isValidAt(bytes32 certHash, uint64 timestamp) external view returns (bool);

    /// @notice ISO 3166-1 alpha-2 country of an anchored CSCA ("" if absent).
    /// @dev Does not revert. An empty string means the hash is not anchored, since
    ///      anchoring rejects an empty country code.
    /// @param certHash The certificate hash to look up.
    /// @return The country code, or the empty string if not anchored.
    function countryOf(bytes32 certHash) external view returns (string memory);

    /// @notice Number of distinct CSCA hashes ever anchored (append-only count).
    /// @dev Never decreases, including when an anchor is retired via [tightenValidTo],
    ///      so this is not a count of currently-valid anchors.
    /// @return The total number of anchored certificate hashes.
    function count() external view returns (uint256);
}
