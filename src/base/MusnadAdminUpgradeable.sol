// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
// Not the -upgradeable package: OpenZeppelin flagged ReentrancyGuard stateless in
// v5.5 and stopped transpiling it, so ReentrancyGuardUpgradeable no longer exists.
// The replacement is storage-identical (same ERC-7201 slot
// 0x9b779b17...cc55f00), declares no state variable, and treats an uninitialized
// slot as not-entered, so the live proxies migrate onto it without a write.
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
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
    ReentrancyGuard,
    UUPSUpgradeable
{
    using SafeERC20 for IERC20;

    /// @dev Continuity declaration for the reentrancy-guard namespace. Not read or
    ///      written by anything here.
    ///
    ///      The live proxies were deployed against OZ v5.0.2, whose
    ///      `ReentrancyGuardUpgradeable` DECLARED this namespace as an annotated
    ///      struct. The v5.6.1 replacement writes the very same slot
    ///      (0x9b779b17...cc55f00, verified identical in both versions) but reaches
    ///      it through `StorageSlot` and declares no struct, so from an upgrade
    ///      checker's point of view a namespace vanished between the deployed
    ///      implementation and this one. No byte moves and nothing else claims the
    ///      slot, but "a namespace disappeared" is exactly the shape of a real
    ///      storage bug, so it is declared here rather than waived. This is the
    ///      remedy the OpenZeppelin upgrades validator itself prescribes.
    ///
    ///      ERC-7201 namespaced structs occupy no sequential slot, so this adds no
    ///      storage. The `__gap`-less base contract stays `__gap`-less.
    /// @custom:storage-location erc7201:openzeppelin.storage.ReentrancyGuard
    struct ReentrancyGuardStorage {
        uint256 _status;
    }

    /// @notice Role permitted to authorise a UUPS upgrade. Production holds this in
    ///         a TimelockController, so an implementation change is delayed and
    ///         observable before it lands.
    /// @dev All roles default to DEFAULT_ADMIN_ROLE as their admin, so whoever holds
    ///      DEFAULT_ADMIN can grant themselves this one and upgrade immediately,
    ///      bypassing the timelock. Separation of duties here is therefore a
    ///      convention rather than an enforced invariant; see AUDIT.md.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice Role permitted to pause and unpause. Deliberately a separate, faster
    ///         key so incident response is not gated behind the upgrade delay.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    /// @notice Role permitted to make routine registry writes: issuer registration,
    ///         rotation, deactivation, reactivation and CSCA anchoring.
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");

    /// @notice Emitted when ERC-20 tokens are rescued off this contract.
    /// @param token The ERC-20 contract, indexed.
    /// @param to Recipient of the rescue, indexed.
    /// @param amount Amount transferred.
    event TokenRescued(address indexed token, address indexed to, uint256 amount);

    /// @notice Emitted when ETH is rescued off this contract.
    /// @param to Recipient of the rescue, indexed.
    /// @param amount Wei transferred.
    event EthRescued(address indexed to, uint256 amount);

    error ZeroAddress();
    error EthRescueFailed();

    /// @dev Initialize the admin layer and grant every role to `admin`. A caller
    ///      (a registry `initialize`) may afterward split duties by granting the
    ///      individual roles to more granular principals and revoking `admin`.
    function __MusnadAdmin_init(address admin) internal onlyInitializing {
        __AccessControl_init();
        __Pausable_init();
        // No __ReentrancyGuard_init and no __UUPSUpgradeable_init. Both modules
        // are `@custom:stateless` from OZ v5.5 and neither declares an
        // initializer any more: the upgradeable package now re-exports the
        // canonical contracts rather than transpiling them. The reentrancy slot
        // reads 0 (not-entered), which is correct, and UUPS held no state to
        // initialize in the first place.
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
    /// @param token The ERC-20 to return.
    /// @param to Recipient. Chosen by the caller because the party owed misdirected
    ///        funds is unknowable at deploy time. Must be non-zero (`ZeroAddress`).
    /// @param amount Amount to transfer. Not checked against the balance; the
    ///        transfer reverts on its own if it exceeds it.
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
    ///
    ///      `test/EthAccrual.t.sol` now checks that claim instead of asserting it.
    ///      One candidate route was investigated and ruled out: `upgradeToAndCall`
    ///      IS payable and `ERC1967Utils` only calls `_checkNonPayable()` on empty
    ///      data, so value plus non-empty data looks like a way in. It is not one
    ///      here, because the non-empty branch delegatecalls the new implementation
    ///      and no function on any registry is payable, so solc's own callvalue
    ///      check rejects it. Adding a single payable function to a registry would
    ///      open that door; the test fails if anyone does.
    /// @param to Recipient. Must be non-zero (`ZeroAddress`).
    /// @param amount Wei to send. Reverts `EthRescueFailed` if the recipient rejects
    ///        it or runs out of gas.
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
