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
    /// @dev    The tag below tells the OpenZeppelin upgrades validator that this
    ///         reinitializer IS the initializer for the transitional *RolesV2
    ///         impls: it calls every parent `__*_init`. The validator skips
    ///         `reinitializer` functions unless told otherwise, so without it the
    ///         body is never checked. Keep the tag on its own line with no prose:
    ///         trailing text on an oz-upgrades NatSpec tag is parsed as arguments.
    /// @custom:oz-upgrades-validate-as-initializer
    function migrateToRoles() external reinitializer(2) {
        __AccessControl_init();
        __Pausable_init();
        // No __ReentrancyGuard_init / __UUPSUpgradeable_init: both modules are
        // stateless from OZ v5.5 and no longer declare initializers.
        _grantAllAdminRoles(_legacyOwner());
    }

    function _legacyOwner() private view returns (address o) {
        bytes32 slot = _OWNABLE_STORAGE;
        assembly {
            o := sload(slot)
        }
    }
}
