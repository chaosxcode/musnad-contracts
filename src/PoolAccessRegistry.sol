// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MusnadAdmin} from "./base/MusnadAdmin.sol";
import {IPoolAccessGate} from "./interfaces/IPoolAccessGate.sol";

/// @title PoolAccessRegistry
/// @notice The pilot access gate for credential-gated Uniswap v4 pools. The Musnad
///         verifier server (a `GRANTER_ROLE` holder) records, per EVM address, a
///         unix expiry until which that address is allowed to swap. It writes a grant
///         only after off-chain proof that the address's controller holds a valid,
///         non-revoked, non-sanctioned passport-backed credential (see the verifier
///         grant flow). A Uniswap v4 `beforeSwap` hook reads `isAllowed(msg.sender)`.
/// @dev    Specification: the UniswapV4 credential-gated pool ADR + ADR-0072. Kept
///         deliberately small (one SLOAD in `isAllowed`) and non-upgradeable for the
///         pilot; the address->credential binding lives here because nothing on-chain
///         otherwise links an EVM address to a Musnad DID. Expiry bounds each grant so
///         that revocation / sanctions changes propagate: the verifier re-grants on
///         renewal and can `revoke` immediately.
///
///         Access (ADR-0072): DEFAULT_ADMIN_ROLE (a multisig/timelock in prod) manages
///         roles, pause, and rescue; GRANTER_ROLE (the verifier's OpenBao-held key)
///         grants / revokes access. Rotating the verifier key is `grantRole` /
///         `revokeRole` on GRANTER_ROLE. Inherits pause + ERC-20/ETH rescue from
///         [MusnadAdmin]; the registry itself never custodies value.
contract PoolAccessRegistry is MusnadAdmin, IPoolAccessGate {
    /// @notice The verifier backend role permitted to grant / revoke access.
    bytes32 public constant GRANTER_ROLE = keccak256("GRANTER_ROLE");

    /// @notice Unix-seconds expiry per account. 0 (or a past value) means "not allowed".
    mapping(address => uint64) public expiryOf;

    /// @notice Emitted when an account is granted swap access, or has an existing
    ///         grant replaced. A re-grant emits again rather than being a no-op.
    /// @param account The address granted access, indexed.
    /// @param expiry Unix seconds after which the grant lapses on its own.
    event AccessGranted(address indexed account, uint64 expiry);

    /// @notice Emitted when an account's access is revoked before its expiry.
    /// @param account The address revoked, indexed. Emitted even if the account had
    ///        no live grant, so this is not proof access existed.
    event AccessRevoked(address indexed account);

    error NotAuthorized();
    error ExpiryInPast();
    error ZeroAddressArg();

    /// @notice Deploy with the two keys split: an admin that governs and a granter
    ///         that operates. The granter deliberately cannot pause, rescue or manage
    ///         roles, so the verifier's hot key is limited to granting and revoking.
    /// @param admin the admin (multisig/timelock in prod): role management, pause, rescue.
    /// @param granter the verifier server's EVM key (OpenBao-held) that grants access.
    constructor(address admin, address granter) {
        if (admin == address(0) || granter == address(0)) revert ZeroAddressArg();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(GRANTER_ROLE, granter);
    }

    /// @notice Grant `account` swap access until `expiry` (unix seconds). Granter only.
    /// @dev Reverts if `expiry` is not in the future so a grant is never a no-op.
    ///      Administrative write: blocked while paused.
    /// @param account The address to allow. Rejected when zero: granting to
    ///        `address(0)` cannot be exploited, because nothing can call as the zero
    ///        address, but it is always a mistake, and a grant that silently does
    ///        nothing is worse than one that fails. Defence in depth, and cheaper
    ///        than the SSTORE it prevents.
    /// @param expiry Unix seconds after which access lapses without any further call.
    ///        Must be strictly in the future (`ExpiryInPast`). Replaces any existing
    ///        expiry outright, so this can shorten a grant as well as extend it.
    function grant(address account, uint64 expiry) external onlyRole(GRANTER_ROLE) whenNotPaused {
        if (account == address(0)) revert ZeroAddressArg();
        if (expiry <= block.timestamp) revert ExpiryInPast();
        expiryOf[account] = expiry;
        emit AccessGranted(account, expiry);
    }

    /// @notice Immediately revoke `account`. A GRANTER (verifier) or the DEFAULT_ADMIN
    ///         (emergency) may call.
    /// @dev Safety write: intentionally callable even while paused, so access can
    ///      always be pulled during an incident.
    /// @param account The address to revoke. Idempotent: revoking an account that
    ///        never had access succeeds and still emits.
    function revoke(address account) external {
        if (!hasRole(GRANTER_ROLE, msg.sender) && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            revert NotAuthorized();
        }
        expiryOf[account] = 0;
        emit AccessRevoked(account);
    }

    /// @inheritdoc IPoolAccessGate
    function isAllowed(address account) external view returns (bool) {
        return expiryOf[account] > block.timestamp;
    }
}
