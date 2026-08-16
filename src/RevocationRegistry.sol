// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MusnadAdminUpgradeable} from "./base/MusnadAdminUpgradeable.sol";

import {IRevocationRegistry} from "./interfaces/IRevocationRegistry.sol";
import {IIdentityRegistry} from "./interfaces/IIdentityRegistry.sol";

/// @title RevocationRegistry
/// @notice Per-issuer current Merkle root + per-credential revocation flag.
///         Issuer's chain-operator address (registered in IdentityRegistry)
///         is the only caller allowed to write.
/// @dev    Specification: code/smart-contracts/README.md §5. The 100-epoch
///         scan limit on `isRootRecent` caps the worst-case gas; longer
///         histories must be served off-chain by an indexer.
///         UUPS-upgradeable (ADR-0041): deployed behind an ERC1967 proxy;
///         `identityRegistry` is set once in `initialize` (was an immutable).
///         The admin layer (roles, pause, rescue, `_authorizeUpgrade`) lives in
///         [MusnadAdminUpgradeable] (ADR-0072). Writes stay issuer-gated
///         (`onlyIssuer`); the admin roles govern only upgrade / pause / rescue.
contract RevocationRegistry is MusnadAdminUpgradeable, IRevocationRegistry {
    /// @notice Hard ceiling on how many epochs [isRootRecent] walks back. Bounds the
    ///         gas an untrusted `windowSec` can cost, at the price of making roots
    ///         older than the last 100 anchors unreachable on-chain.
    uint256 public constant MAX_RECENT_SCAN = 100;

    struct RootRecord {
        bytes32 root;
        uint64 timestamp;
    }

    /// @notice The IdentityRegistry this contract authenticates issuers against. Set
    ///         once at initialization and never changed, so a compromise here cannot
    ///         be redirected at a substitute registry without a UUPS upgrade.
    IIdentityRegistry public identityRegistry;

    // did -> current epoch number (0 means no roots anchored yet)
    mapping(string => uint256) private _currentEpoch;
    // did -> epoch -> RootRecord (append-only)
    mapping(string => mapping(uint256 => RootRecord)) private _rootHistory;
    // (did, cid) -> revoked? - keyed by hash of (did, cid) so we don't
    // need a nested mapping with string key (more gas-efficient).
    mapping(bytes32 => bool) private _revoked;

    /// @dev Reserved storage for future variables in this contract (50 slots).
    uint256[50] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialize the proxy. `identityRegistry` is the (stable) address
    ///         of the IdentityRegistry proxy; `initialOwner` controls upgrades.
    /// @param initialOwner Bootstrap holder of every admin role.
    /// @param identityRegistryAddress The IdentityRegistry PROXY address, not an
    ///        implementation: this is stored permanently and must survive upgrades of
    ///        that contract.
    function initialize(address initialOwner, address identityRegistryAddress) external initializer {
        __MusnadAdmin_init(initialOwner);
        identityRegistry = IIdentityRegistry(identityRegistryAddress);
    }

    modifier onlyIssuer(string calldata did) {
        address expected = identityRegistry.getChainOperator(did);
        if (expected == address(0)) revert UnknownIssuer(did);
        if (msg.sender != expected) revert NotIssuer(msg.sender, expected);
        _;
    }

    /// @dev `onlyIssuer` plus a liveness check, for administrative writes only.
    ///
    ///      `onlyIssuer` authenticates the chain operator and nothing else, and
    ///      `deactivateIssuer` never clears the operator. So a deactivated issuer
    ///      could keep advancing its Merkle root: after the documented incident
    ///      response ("deactivate the compromised issuer") the compromised key
    ///      still worked here, and the two registries disagreed about the same
    ///      incident. Deliberately NOT applied to `revoke`, for the same reason
    ///      that write is not paused-gated.
    modifier onlyActiveIssuer(string calldata did) {
        address expected = identityRegistry.getChainOperator(did);
        if (expected == address(0)) revert UnknownIssuer(did);
        if (msg.sender != expected) revert NotIssuer(msg.sender, expected);
        if (!identityRegistry.isActive(did)) revert IssuerInactive(did);
        _;
    }

    // ───────────── Mutators ─────────────

    /// @inheritdoc IRevocationRegistry
    function updateRoot(string calldata did, bytes32 root)
        external
        onlyActiveIssuer(did)
        whenNotPaused
    {
        uint256 prevEpoch = _currentEpoch[did];
        uint256 newEpoch = prevEpoch + 1;
        _currentEpoch[did] = newEpoch;

        // Recorded timestamps must never decrease across epochs, because
        // [isRootRecent] exits its backward scan the moment it sees an epoch
        // older than the window, on the assumption that earlier epochs are older
        // still. That assumption is a property of the CHAIN, not of this
        // contract, and it is not guaranteed everywhere we anchor.
        //
        // CLAMPED rather than reverted, deliberately. Reverting would let a
        // chain-level timestamp anomaly block revocation-root updates outright,
        // and blocking revocation is the one failure direction this registry must
        // never take: the same reason `revoke` is callable while paused. Clamping
        // can only make a root look marginally NEWER, bounded by the chain's own
        // drift, and it keeps the scan's invariant true by construction.
        uint64 ts = uint64(block.timestamp);
        if (prevEpoch != 0) {
            uint64 prevTs = _rootHistory[did][prevEpoch].timestamp;
            if (ts < prevTs) ts = prevTs;
        }
        _rootHistory[did][newEpoch] = RootRecord({root: root, timestamp: ts});
        emit RootUpdated(did, did, root, newEpoch, ts);
    }

    /// @inheritdoc IRevocationRegistry
    /// @dev Safety write: intentionally NOT `whenNotPaused` so a compromised
    ///      credential can always be revoked, even during an emergency pause.
    function revoke(string calldata did, bytes32 cid) external onlyIssuer(did) {
        bytes32 key = _revKey(did, cid);
        if (_revoked[key]) revert AlreadyRevoked(cid);
        _revoked[key] = true;
        emit Revoked(did, did, cid, msg.sender, block.timestamp);
    }

    // ───────────── Views ─────────────

    /// @inheritdoc IRevocationRegistry
    function currentRoot(string calldata did) external view returns (bytes32) {
        uint256 ep = _currentEpoch[did];
        if (ep == 0) return bytes32(0);
        return _rootHistory[did][ep].root;
    }

    /// @inheritdoc IRevocationRegistry
    function rootAt(string calldata did, uint256 epoch)
        external
        view
        returns (bytes32 root, uint64 timestamp)
    {
        RootRecord storage rec = _rootHistory[did][epoch];
        return (rec.root, rec.timestamp);
    }

    /// @inheritdoc IRevocationRegistry
    function epochCount(string calldata did) external view returns (uint256) {
        return _currentEpoch[did];
    }

    /// @inheritdoc IRevocationRegistry
    function isRevoked(string calldata did, bytes32 cid) external view returns (bool) {
        return _revoked[_revKey(did, cid)];
    }

    /// @inheritdoc IRevocationRegistry
    function isRootCurrent(string calldata did, bytes32 root) external view returns (bool) {
        uint256 ep = _currentEpoch[did];
        if (ep == 0) return false;
        return _rootHistory[did][ep].root == root;
    }

    /// @inheritdoc IRevocationRegistry
    function isRootRecent(
        string calldata did,
        bytes32 root,
        uint256 windowSec
    ) external view returns (bool) {
        uint256 ep = _currentEpoch[did];
        if (ep == 0) return false;
        uint256 cutoff = block.timestamp > windowSec ? block.timestamp - windowSec : 0;

        // Walk back at most MAX_RECENT_SCAN epochs. Older epochs require an
        // off-chain indexer.
        uint256 scanFloor = ep > MAX_RECENT_SCAN ? ep - MAX_RECENT_SCAN + 1 : 1;
        for (uint256 i = ep; i >= scanFloor; ) {
            RootRecord storage rec = _rootHistory[did][i];
            if (rec.timestamp < cutoff) return false; // older than window - earlier epochs are even older
            if (rec.root == root) return true;
            unchecked {
                if (i == 0) break;
                i--;
            }
        }
        return false;
    }

    // ───────────── Internal ─────────────

    function _revKey(string calldata did, bytes32 cid) private pure returns (bytes32) {
        return keccak256(abi.encode(did, cid));
    }
}
