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

// The three `missing-initializer` waivers below are deliberate, and the reason is
// the same for each. These are upgrade targets for an ALREADY-INITIALIZED live
// proxy, never a fresh deploy (see the note above), so a fresh `initialize` would
// be the wrong shape: the storage it would write is already written.
// `RoleMigration.migrateToRoles` is the initializer for this path and carries
// `@custom:oz-upgrades-validate-as-initializer` so the validator checks its body.
// Without the waiver the validator reports "Missing initializer" and declines to
// check the three contracts that four live proxies are currently running.
//
// The tag takes ONLY its argument list: any prose on the same NatSpec tag is
// parsed as an argument and throws "argument not recognized".

/// @title IdentityRegistryRolesV2
/// @notice HISTORICAL. IdentityRegistry plus the one-shot `migrateToRoles` used to move a
///         live Ownable2Step proxy onto the role model. Retained so the
///         implementation an auditor finds in a proxy's upgrade history on a block
///         explorer can be reproduced from source; not for new deployments.
///         `script/check-deployment-impls.sh` fails if any recorded deployment
///         still points at one of these.
/// @custom:oz-upgrades-unsafe-allow missing-initializer
contract IdentityRegistryRolesV2 is IdentityRegistry, RoleMigration {}

/// @title RevocationRegistryRolesV2
/// @notice HISTORICAL. RevocationRegistry plus the one-shot `migrateToRoles` used to move a
///         live Ownable2Step proxy onto the role model. Retained so the
///         implementation an auditor finds in a proxy's upgrade history on a block
///         explorer can be reproduced from source; not for new deployments.
///         `script/check-deployment-impls.sh` fails if any recorded deployment
///         still points at one of these.
/// @custom:oz-upgrades-unsafe-allow missing-initializer
contract RevocationRegistryRolesV2 is RevocationRegistry, RoleMigration {}

/// @title CscaRegistryRolesV2
/// @notice HISTORICAL. CscaRegistry plus the one-shot `migrateToRoles` used to move a
///         live Ownable2Step proxy onto the role model. Retained so the
///         implementation an auditor finds in a proxy's upgrade history on a block
///         explorer can be reproduced from source; not for new deployments.
///         `script/check-deployment-impls.sh` fails if any recorded deployment
///         still points at one of these.
/// @custom:oz-upgrades-unsafe-allow missing-initializer
contract CscaRegistryRolesV2 is CscaRegistry, RoleMigration {}
