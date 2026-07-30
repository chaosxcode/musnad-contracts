// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title MusnadAdminUpgradeable
/// @notice Shared admin layer for the UUPS-upgradeable Musnad registries:
///         role-based access control (separation of duties), an emergency pause,
///         UUPS upgrade authorization, and an admin-gated ERC-20 / ETH rescue.
///         Specification: ADR-0072.
/// @dev    Roles (institution-grade separation of duties):
///           - DEFAULT_ADMIN_ROLE: grants/revokes roles; performs rescue.
///           - UPGRADER_ROLE:      authorizes UUPS upgrades (a TimelockController
///                                 in production, so upgrades are delayed +
///                                 observable).
///           - PAUSER_ROLE:        pause / unpause. Deliberately a SEPARATE role
///                                 from UPGRADER so an emergency pause can use a
///                                 faster key and is not gated behind the upgrade
///                                 timelock delay.
///           - REGISTRAR_ROLE:     routine registry writes (e.g. issuer
///                                 registration).
///
///         Storage: AccessControl / Pausable / ReentrancyGuard / UUPS all use OZ
///         v5 ERC-7201 namespaced storage, so this base adds NO sequential
///         storage slots. A registry can therefore migrate onto this base (or add
///         it) WITHOUT moving its own state, and this base intentionally declares
///         NO `__gap` (a sequential gap here would shift every derived contract's
///         existing slots). If base-level fields are ever needed, add them via a
///         dedicated ERC-7201 namespaced struct, never as plain slots.
///
///         Rescue rationale: none of the Musnad contracts are designed to custody
///         value. `rescueERC20` / `rescueETH` exist only to return tokens / ETH
///         mistakenly sent to a registry address (a common, costly user error).
///         They are a safety valve, not a custody feature: DEFAULT_ADMIN-gated,
///         reentrancy-guarded, and event-logged.
abstract contract MusnadAdminUpgradeable is
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    UUPSUpgradeable
{
    using SafeERC20 for IERC20;

    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");

    /// @notice Emitted when ERC-20 tokens are rescued off this contract.
    event TokenRescued(address indexed token, address indexed to, uint256 amount);
    /// @notice Emitted when ETH is rescued off this contract.
    event EthRescued(address indexed to, uint256 amount);

    error ZeroAddress();
    error EthRescueFailed();

    /// @dev Initialize the admin layer and grant every role to `admin`. A caller
    ///      (a registry `initialize`) may afterward split duties by granting the
    ///      individual roles to more granular principals and revoking `admin`.
    function __MusnadAdmin_init(address admin) internal onlyInitializing {
        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __UUPSUpgradeable_init();
        _grantAllAdminRoles(admin);
    }

    /// @dev Grants DEFAULT_ADMIN + UPGRADER + PAUSER + REGISTRAR to `admin`. Used
    ///      by both fresh initialization and the live-proxy role migration.
    function _grantAllAdminRoles(address admin) internal {
        if (admin == address(0)) revert ZeroAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(REGISTRAR_ROLE, admin);
    }

    /// @notice Pause administrative writes (break-glass). By design, safety writes
    ///         such as credential revocation / issuer deactivation remain callable
    ///         while paused (see the individual registries) so a pause can never
    ///         strand verification or block killing a compromised credential.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Resume administrative writes.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /// @notice Return ERC-20 `token` mistakenly sent to this contract to `to`.
    /// @dev DEFAULT_ADMIN only; reentrancy-guarded; SafeERC20 for non-standard tokens.
    function rescueERC20(IERC20 token, address to, uint256 amount)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonReentrant
    {
        if (to == address(0)) revert ZeroAddress();
        token.safeTransfer(to, amount);
        emit TokenRescued(address(token), to, amount);
    }

    /// @notice Return ETH mistakenly sent to this contract to `to`.
    /// @dev DEFAULT_ADMIN only; reentrancy-guarded. These contracts have no
    ///      `receive`/`payable` path, so a balance can only arise via `selfdestruct`
    ///      or a coinbase; this is a belt-and-suspenders recovery.
    function rescueETH(address to, uint256 amount)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonReentrant
    {
        if (to == address(0)) revert ZeroAddress();
        // The destination is chosen by DEFAULT_ADMIN (role-gated + nonReentrant); this
        // is a rescue of misdirected ETH, not a user-controlled value flow. Reviewed.
        // slither-disable-next-line arbitrary-send-eth
        (bool ok, ) = payable(to).call{value: amount}("");
        if (!ok) revert EthRescueFailed();
        emit EthRescued(to, amount);
    }

    /// @dev UUPS upgrade authorization: UPGRADER_ROLE only (a timelock in prod).
    function _authorizeUpgrade(address newImplementation) internal override onlyRole(UPGRADER_ROLE) {}
}
