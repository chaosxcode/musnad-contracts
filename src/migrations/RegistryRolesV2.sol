// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IdentityRegistry} from "../IdentityRegistry.sol";
import {RevocationRegistry} from "../RevocationRegistry.sol";
import {CscaRegistry} from "../CscaRegistry.sol";
import {RoleMigration} from "../base/RoleMigration.sol";

/// @title Registry role-migration implementations (ADR-0072)
/// @notice Transitional UUPS implementations used ONCE to migrate the live
///         Ownable2Step registry proxies onto the AccessControl role model. Each
///         is the canonical registry plus the [RoleMigration] `migrateToRoles`
///         entrypoint. The live proxy is upgraded to the matching impl via
///         `upgradeToAndCall(impl, abi.encodeCall(RoleMigration.migrateToRoles, ()))`;
///         afterward the proxy may optionally be upgraded to the plain canonical
///         impl (these carry no extra state, only the one-time function).
/// @dev    Fresh deployments never use these: they deploy the canonical registry
///         whose `initialize` already grants roles. `migrateToRoles` is safe even
///         if mistakenly targeted at a fresh proxy (it reverts; see RoleMigration).

contract IdentityRegistryRolesV2 is IdentityRegistry, RoleMigration {}

contract RevocationRegistryRolesV2 is RevocationRegistry, RoleMigration {}

contract CscaRegistryRolesV2 is CscaRegistry, RoleMigration {}
