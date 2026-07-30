// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MusnadAdminUpgradeable} from "./MusnadAdminUpgradeable.sol";

/// @title RoleMigration
/// @notice One-time migration mixin that moves an ALREADY-DEPLOYED Ownable2Step
///         registry proxy onto the [MusnadAdminUpgradeable] role model (ADR-0072)
///         WITHOUT bricking it. When a live proxy is upgraded to an impl that
///         inherits the role base, its AccessControl storage starts empty, so no
///         one holds any role and `_authorizeUpgrade` (UPGRADER_ROLE) would be
///         permanently unsatisfiable. `migrateToRoles` initializes the role /
///         pause / guard storage and grants the roles in the SAME upgrade tx.
/// @dev    Used only as a transitional implementation: the live proxy is upgraded
///         with
///           upgradeToAndCall(rolesV2Impl,
///                            abi.encodeCall(RoleMigration.migrateToRoles, ()))
///         authorized by the OLD impl's owner-gated `_authorizeUpgrade`.
///
///         Front-run + fresh-proxy safe: it grants every role to the address in
///         the LEGACY OZ Ownable ERC-7201 slot (the pre-existing owner), never to
///         the caller or a parameter. On a fresh (new-base) proxy that slot is
///         zero, so `_grantAllAdminRoles` reverts `ZeroAddress` and the function
///         cannot be abused to seize a freshly deployed proxy; on a genuine live
///         proxy it grants to the rightful owner regardless of who calls. Runs at
///         most once (`reinitializer(2)`).
abstract contract RoleMigration is MusnadAdminUpgradeable {
    /// @dev ERC-7201 location of OZ `OwnableUpgradeable` storage
    ///      (keccak256("openzeppelin.storage.Ownable") per ERC-7201). The struct's
    ///      only field `_owner` occupies this base slot. Verified against
    ///      OwnableUpgradeable.OwnableStorageLocation.
    bytes32 private constant _OWNABLE_STORAGE =
        0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300;

    /// @notice One-time migration entrypoint: initialize the admin-layer storage
    ///         and grant all admin roles to the pre-existing owner. See docs.
    function migrateToRoles() external reinitializer(2) {
        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __UUPSUpgradeable_init();
        _grantAllAdminRoles(_legacyOwner());
    }

    function _legacyOwner() private view returns (address o) {
        bytes32 slot = _OWNABLE_STORAGE;
        assembly {
            o := sload(slot)
        }
    }
}
